// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2018, Linaro Limited
 */

#include <err.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* OP-TEE TEE client API (built by optee_client) */
#include <tee_client_api.h>

/* For the UUID (found in the TA's h-file(s)) */
#include <acipher_ta.h>
// 在文件开头添加必要的头文件
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/bn.h>

#include <unistd.h>
#include <arpa/inet.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>

#include "optee_rsa_sets.h"



// 全局统计信息
static struct {
    uint32_t total_operations;
    uint32_t success_operations;
    uint32_t error_operations;
    time_t start_time;
} server_stats = {0, 0, 0, 0};

static void usage(int argc, char *argv[])
{
	fprintf(stderr, "operations:\n");
	fprintf(stderr, "  gen <key_size>                                       - Generate RSA key pair and display keys\n");
	fprintf(stderr, "  sha256 <input_str>                                   - Generate SHA256\n");
	fprintf(stderr, "  secure_storage_write <object_id> <input_str>         - Write to secure storage\n");
	fprintf(stderr, "  secure_storage_read <object_id>                      - Read from secure storage\n");
	fprintf(stderr, "  secure_storage_delete <object_id>                    - Delete from secure storage\n");
	fprintf(stderr, "  secure_storage_public_key <object_id> <key_file>     - Store object_id public key to secure storage\n");
	fprintf(stderr, "  ---------------------------------------------------------------------------------------------------\n");
	fprintf(stderr, "  test_ta_fun <random_size>                            - Generate random data\n");
	fprintf(stderr, "  ---------------------------------------------------------------------------------------------------\n");
	fprintf(stderr, "  ++++++++++++++++++++++++++++++++git trust chain +++++++++++++++++++++++++++++++++++++++++++++++++++\n");
	fprintf(stderr, "  ---------------------------------------------------------------------------------------------------\n");
	fprintf(stderr, "  init_git_repo <founder_public_key>                    - Initialize a remote repository \n");
	fprintf(stderr, "  gen_contribute_data                                   - Generate contribute_data \n");
	fprintf(stderr, "  send_contribute_data                                  - Send contribute_data to TA \n");
	
	exit(1);
}

static void teec_err(TEEC_Result res, uint32_t eo, const char *str)
{
	errx(1, "%s: %#" PRIx32 " (error origin %#" PRIx32 ")", str, res, eo);
}

static void generate_rsa_key(TEEC_Session *sess, uint32_t key_size)
{
	TEEC_Operation op = {0};
	TEEC_Result res;
	uint32_t eo;

	// 设置参数类型：第一个参数是输入值，第二个参数是输出缓冲区
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	
	// 设置密钥大小参数
	op.params[0].value.a = key_size;
	
	// 第一次调用：获取所需缓冲区大小
	res = TEEC_InvokeCommand(sess, TA_ACIPHER_CMD_GEN_KEY, &op, &eo);
	if (res == TEEC_ERROR_SHORT_BUFFER) {
		// 分配所需大小的缓冲区
		uint32_t required_size = op.params[1].tmpref.size;
		printf("Required buffer size: %u bytes\n", required_size);
		
		uint8_t *key_buffer = malloc(required_size);
		if (!key_buffer) {
			err(1, "Cannot allocate key buffer of size %u", required_size);
		}
		
		// 设置输出缓冲区
		op.params[1].tmpref.buffer = key_buffer;
		op.params[1].tmpref.size = required_size;
		
		// 第二次调用：获取实际密钥数据
		res = TEEC_InvokeCommand(sess, TA_ACIPHER_CMD_GEN_KEY, &op, &eo);
		if (res == TEEC_SUCCESS) {
			printf("Successfully generated RSA key\n");
			printf("Key data size: %zu bytes\n", op.params[1].tmpref.size);
			
			// 解析和显示密钥数据
			parse_and_display_rsa_key(key_buffer, op.params[1].tmpref.size);
			
			// 转换为PKCS#8 PEM格式
			rsa_key_revert_to_pkcs8(key_buffer, op.params[1].tmpref.size);
		} else {
			teec_err(res, eo, "TEEC_InvokeCommand(TA_ACIPHER_CMD_GEN_KEY)");
		}
		
		free(key_buffer);
	} else if (res != TEEC_SUCCESS) {
		teec_err(res, eo, "TEEC_InvokeCommand(TA_ACIPHER_CMD_GEN_KEY)");
	}
}


static void gen_sha256(TEEC_Session *sess, const char *input_str)
{
	TEEC_Operation op = {0};
	TEEC_Result res;
	uint32_t eo;

	printf("\n=== SHA256 Hash Generation ===\n");

	// 检查输入字符串
	if (!input_str || strlen(input_str) == 0) {
		fprintf(stderr, "Error: Empty input string\n");
		return;
	}

	size_t data_len = strlen(input_str);
	printf("Input string: %s\n", input_str);
	printf("Input length: %zu bytes\n", data_len);

	// 设置参数类型：第一个参数是输入数据，第二个参数是输出哈希值
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	
	// 设置输入数据
	op.params[0].tmpref.buffer = (void*)input_str;
	op.params[0].tmpref.size = data_len;
	
	// 第一次调用：获取所需输出缓冲区大小
	res = TEEC_InvokeCommand(sess, TA_ACIPHER_CMD_GEN_SHA256, &op, &eo);
	if (res == TEEC_ERROR_SHORT_BUFFER) {
		// 获取所需大小
		uint32_t required_size = op.params[1].tmpref.size;
		printf("Required hash buffer size: %u bytes\n", required_size);
		
		// 分配输出缓冲区
		uint8_t *hash_buffer = malloc(required_size);
		if (!hash_buffer) {
			err(1, "Cannot allocate hash buffer of size %u", required_size);
		}
		
		// 设置输出缓冲区
		op.params[1].tmpref.buffer = hash_buffer;
		op.params[1].tmpref.size = required_size;
		
		// 第二次调用：获取实际哈希值
		res = TEEC_InvokeCommand(sess, TA_ACIPHER_CMD_GEN_SHA256, &op, &eo);
		if (res == TEEC_SUCCESS) {
			uint32_t actual_size = op.params[1].tmpref.size;
			printf("✓ SHA256 hash computed successfully\n");
			printf("Hash size: %u bytes\n", actual_size);
			
			// 显示哈希值（紧凑格式）
			printf("SHA256 Hash: ");
			for (uint32_t i = 0; i < actual_size; i++) {
				printf("%02x", hash_buffer[i]);
			}
			printf("\n");
			
			// 显示哈希值的格式化版本（每8字节换行）
			printf("Hash (formatted):\n");
			for (uint32_t i = 0; i < actual_size; i++) {
				printf("%02x ", hash_buffer[i]);
				if ((i + 1) % 8 == 0) printf("\n");
			}
			printf("\n");
			
		} else {
			teec_err(res, eo, "TEEC_InvokeCommand(TA_ACIPHER_CMD_GEN_SHA256)");
		}
		
		free(hash_buffer);
	} else if (res != TEEC_SUCCESS) {
		teec_err(res, eo, "TEEC_InvokeCommand(TA_ACIPHER_CMD_GEN_SHA256)");
	}
}

static void secure_storage_write(TEEC_Session *sess, const char *object_id, const char *input_str)
{
	TEEC_Operation op = {0};
	TEEC_Result res;
	uint32_t eo;

	printf("\n=== Secure Storage Write ===\n");

	// 检查参数
	if (!object_id || strlen(object_id) == 0) {
		fprintf(stderr, "Error: Invalid object ID\n");
		return;
	}

	if (!input_str) {
		fprintf(stderr, "Error: Invalid input string\n");
		return;
	}

	size_t obj_id_len = strlen(object_id);
	size_t data_len = strlen(input_str);

	printf("Object ID: %s\n", object_id);
	printf("Object ID length: %zu bytes\n", obj_id_len);
	printf("Input data: %s\n", input_str);
	printf("Data length: %zu bytes\n", data_len);

	// 设置参数类型：第一个参数是对象ID，第二个参数是输入数据
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_INPUT,
					 TEEC_NONE, TEEC_NONE);
	
	// 设置对象ID参数
	op.params[0].tmpref.buffer = (void *)object_id;
	op.params[0].tmpref.size = obj_id_len;
	
	// 设置输入数据参数
	op.params[1].tmpref.buffer = (void *)input_str;
	op.params[1].tmpref.size = data_len;

	// 调用TA命令写入安全存储
	res = TEEC_InvokeCommand(sess, TA_SECURE_STORAGE_CMD_WRITE_RAW, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "TEEC_InvokeCommand failed: %#" PRIx32 " origin %#" PRIx32 "\n", res, eo);
		return;
	}

	printf("Successfully wrote data to secure storage\n");
	printf("Object ID: %s\n", object_id);
	printf("Data written: %s\n", input_str);
}

static void secure_storage_read(TEEC_Session *sess, const char *object_id)
{
	TEEC_Operation op = {0};
	TEEC_Result res;
	uint32_t eo;

	printf("\n=== Secure Storage Read ===\n");

	// 检查参数
	if (!object_id || strlen(object_id) == 0) {
		fprintf(stderr, "Error: Invalid object ID\n");
		return;
	}

	size_t obj_id_len = strlen(object_id);
	printf("Object ID: %s\n", object_id);
	printf("Object ID length: %zu bytes\n", obj_id_len);

	// 设置参数类型：第一个参数是对象ID，第二个参数是输出缓冲区
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	
	// 设置对象ID参数
	op.params[0].tmpref.buffer = (void *)object_id;
	op.params[0].tmpref.size = obj_id_len;
	
	// 第一次调用：获取所需缓冲区大小
	op.params[1].tmpref.buffer = NULL;
	op.params[1].tmpref.size = 0;

	res = TEEC_InvokeCommand(sess, TA_SECURE_STORAGE_CMD_READ_RAW, &op, &eo);
	if (res == TEEC_ERROR_SHORT_BUFFER) {
		// 分配所需大小的缓冲区
		uint32_t required_size = op.params[1].tmpref.size;
		printf("Required buffer size: %u bytes\n", required_size);
		
		uint8_t *read_buffer = malloc(required_size);
		if (!read_buffer) {
			fprintf(stderr, "Cannot allocate read buffer\n");
			return;
		}
		
		// 第二次调用：实际读取数据
		op.params[1].tmpref.buffer = read_buffer;
		op.params[1].tmpref.size = required_size;
		
		res = TEEC_InvokeCommand(sess, TA_SECURE_STORAGE_CMD_READ_RAW, &op, &eo);
		if (res == TEEC_SUCCESS) {
			uint32_t actual_size = op.params[1].tmpref.size;
			printf("Successfully read data from secure storage\n");
			printf("Object ID: %s\n", object_id);
			printf("Data size: %u bytes\n", actual_size);
			printf("Data content: ");
			
			// 显示读取的数据（如果是文本数据）
			for (uint32_t i = 0; i < actual_size; i++) {
				if (read_buffer[i] >= 32 && read_buffer[i] <= 126) {
					printf("%c", read_buffer[i]);
				} else {
					printf("\\x%02x", read_buffer[i]);
				}
			}
			printf("\n");
			
			// 显示十六进制格式
			printf("Data (hex): ");
			for (uint32_t i = 0; i < actual_size; i++) {
				printf("%02x ", read_buffer[i]);
				if ((i + 1) % 16 == 0) printf("\n");
			}
			printf("\n");
			
		} else {
			fprintf(stderr, "TEEC_InvokeCommand failed: %#" PRIx32 " origin %#" PRIx32 "\n", res, eo);
		}
		
		free(read_buffer);
	} else if (res != TEEC_SUCCESS) {
		fprintf(stderr, "TEEC_InvokeCommand failed: %#" PRIx32 " origin %#" PRIx32 "\n", res, eo);
	}
}

static void secure_storage_delete(TEEC_Session *sess, const char *object_id)
{
	TEEC_Operation op = {0};
	TEEC_Result res;
	uint32_t eo;

	printf("\n=== Secure Storage Delete ===\n");

	// 检查参数
	if (!object_id || strlen(object_id) == 0) {
		fprintf(stderr, "Error: Invalid object ID\n");
		return;
	}

	size_t obj_id_len = strlen(object_id);
	printf("Object ID: %s\n", object_id);
	printf("Object ID length: %zu bytes\n", obj_id_len);

	// 设置参数类型：第一个参数是对象ID
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT, TEEC_NONE,
					 TEEC_NONE, TEEC_NONE);
	
	// 设置对象ID参数
	op.params[0].tmpref.buffer = (void *)object_id;
	op.params[0].tmpref.size = obj_id_len;

	// 调用TA命令删除对象
	res = TEEC_InvokeCommand(sess, TA_SECURE_STORAGE_CMD_DELETE_RAW, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "TEEC_InvokeCommand failed: %#" PRIx32 " origin %#" PRIx32 "\n", res, eo);
		return;
	}

	printf("Successfully deleted object from secure storage\n");
	printf("Object ID: %s\n", object_id);
}


static void test_ta_fun(TEEC_Session *sess, uint32_t random_size)
{
	TEEC_Operation op = {0};
	TEEC_Result res;
	uint32_t eo;

	printf("\n=== Test TA Function - Random Number Generation ===\n");
	printf("Requesting random data size: %u bytes\n", random_size);

	// 设置参数类型：第一个参数是输入大小，第二个参数是输出缓冲区
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	
	// 设置随机数大小参数
	op.params[0].value.a = random_size;
	
	// 直接分配4字节缓冲区
	uint8_t *random_buffer = malloc(4);
	if (!random_buffer) {
		fprintf(stderr, "Cannot allocate random buffer\n");
		return;
	}
	
	// 设置输出缓冲区
	op.params[1].tmpref.buffer = random_buffer;
	op.params[1].tmpref.size = 4;
	
	// 调用TA函数获取4字节随机数
	res = TEEC_InvokeCommand(sess, TA_ACIPHER_CMD_TEST_TA_FUN, &op, &eo);
	if (res == TEEC_SUCCESS) {
		uint32_t actual_size = op.params[1].tmpref.size;
		printf("Successfully received random data from TA\n");
		printf("Received data size: %u bytes\n", actual_size);
		
		// 将接收到的4字节数据组合成32位整数（修正字节序）
		uint32_t random_value = 0;
		if (actual_size >= 4) {
			// 使用小端序组合，与TA端对应
			random_value = (random_buffer[3] << 24) |      // 最低字节 → 最高位
						   (random_buffer[2] << 16) |      // 次低字节 → 次高位
						   (random_buffer[1] << 8) |       // 次高字节 → 次低位
						   (random_buffer[0]);             // 最高字节 → 最低位
		}
		
		// 显示随机数信息
		printf("\n=== Random Data Information from TA ===\n");
		printf("Generated 4-byte random integer: 0x%08x (%u)\n", random_value, random_value);
		
	} else {
		fprintf(stderr, "TEEC_InvokeCommand failed: %#" PRIx32 " origin %#" PRIx32 "\n", res, eo);
	}
	
	// 释放内存
	free(random_buffer);
}

static struct contribute_data gen_contribue_data(void)	
{
	printf("\n=== Generate contribute_data structure ===\n");
	
	// Declare contribute_data structure
	struct contribute_data data = {0};
	
	// Set RepID (example value)
	data.RepID = 12345;
	printf("RepID: %u\n", data.RepID);
	
	// Set operation string
	strcpy(data.op, "PUSH");
	printf("Operation: %s\n", data.op);
	
	// Read public key file (.pem)
	FILE *pubkey_file = fopen("public_key.pem", "r");
	if (!pubkey_file) {
		fprintf(stderr, "Error: Could not find public key file public_key.pem\n");
		fprintf(stderr, "Please ensure public_key.pem file is in the current directory\n");
		return data; // Return empty structure
	}
	
	// Read public key file content
	fseek(pubkey_file, 0, SEEK_END);
	long pubkey_size = ftell(pubkey_file);
	fseek(pubkey_file, 0, SEEK_SET);
	
	// Check if file size exceeds buffer limit
	if (pubkey_size > 2048) {
		fprintf(stderr, "Error: Public key file too large (%ld bytes), exceeds buffer limit 2048 bytes\n", pubkey_size);
		fprintf(stderr, "Please use a smaller public key file or increase buffer size\n");
		fclose(pubkey_file);
		return data;
	}
	
	// Read public key data (keep PEM format)
	size_t bytes_read = fread(data.op_key, 1, pubkey_size, pubkey_file);
	fclose(pubkey_file);
	
	// Ensure string ends with null
	if (bytes_read < 2048) {
		data.op_key[bytes_read] = '\0';
	}
	
	printf("Public key file size: %ld bytes\n", bytes_read);
	printf("Public key data read into op_key field (PEM format)\n");
	
	// Validate public key format (check for PEM identifier)
	if (bytes_read > 0) {
		// Check for PEM header
		if (strstr((char*)data.op_key, "-----BEGIN PUBLIC KEY-----") != NULL) {
			printf("Public key format validation: %zu bytes of PKCS#8 PEM format public key read\n", bytes_read);
			printf("PEM header validation: ✓ Contains standard PEM identifier\n");
		} else if (strstr((char*)data.op_key, "-----BEGIN RSA PUBLIC KEY-----") != NULL) {
			printf("Public key format validation: %zu bytes of RSA PEM format public key read\n", bytes_read);
			printf("PEM header validation: ✓ Contains RSA PEM identifier\n");
		} else {
			printf("Public key format validation: %zu bytes read, but standard PEM identifier not detected\n", bytes_read);
			printf("Warning: May not be standard PEM format\n");
		}
	} else {
		fprintf(stderr, "Error: Public key file read failed\n");
		return data;
	}
	
	// Generate hash of contribute data (using example data here)
	// In a real application, this would be a hash of the actual contribution content
	const char *sample_content = "sample contribution content";
	unsigned char hash[SHA256_DIGEST_LENGTH];
	
	// Use OpenSSL to calculate SHA256
	EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
	if (mdctx) {
		EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
		EVP_DigestUpdate(mdctx, sample_content, strlen(sample_content));
		EVP_DigestFinal_ex(mdctx, hash, NULL);
		EVP_MD_CTX_free(mdctx);
		
		// Copy hash to structure
		memcpy(data.contribute_hash, hash, SHA256_DIGEST_LENGTH);
		printf("Contribute hash generated (SHA256)\n");
	} else {
		fprintf(stderr, "Error: Could not create hash context\n");
		return data;
	}
	
	// Read private key file for signing
	FILE *privkey_file = fopen("private_key.pem", "r");
	if (!privkey_file) {
		fprintf(stderr, "Error: Could not find private key file private_key.pem\n");
		fprintf(stderr, "Please ensure private_key.pem file is in the current directory\n");
		return data;
	}
	
	// Read private key (PKCS#8 format)
	BIO *bio = BIO_new_fp(privkey_file, BIO_NOCLOSE);
	EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
	BIO_free(bio);
	fclose(privkey_file);
	
	if (!pkey) {
		fprintf(stderr, "Error: Could not read private key file (PKCS#8 format)\n");
		fprintf(stderr, "Please ensure the private key file is a valid PKCS#8 format\n");
		return data;
	}
	
	// Validate private key type
	if (EVP_PKEY_id(pkey) != EVP_PKEY_RSA) {
		fprintf(stderr, "Error: Private key is not RSA type\n");
		EVP_PKEY_free(pkey);
		return data;
	}
	
	printf("Private key read successfully (PKCS#8 format, RSA type)\n");
	
	// Prepare data to be signed (RepID + op + op_key + contribute_hash)
	unsigned char data_to_sign[4096];  // Increase buffer size to support PKCS#8 format
	size_t data_len = 0;
	
	// Add RepID
	memcpy(data_to_sign + data_len, &data.RepID, sizeof(data.RepID));
	data_len += sizeof(data.RepID);
	
	// Add op
	memcpy(data_to_sign + data_len, data.op, strlen(data.op));
	data_len += strlen(data.op);
	
	// Add op_key (public key in PEM format)
	memcpy(data_to_sign + data_len, data.op_key, bytes_read);
	data_len += bytes_read;
	
	// Add contribute_hash
	memcpy(data_to_sign + data_len, data.contribute_hash, SHA256_DIGEST_LENGTH);
	data_len += SHA256_DIGEST_LENGTH;
	
	// Output data to be signed information
	printf("=== Data to Sign Information ===\n");
	printf("Total data length: %zu bytes\n", data_len);
	printf("RepID length: %zu bytes\n", sizeof(data.RepID));
	printf("op length: %zu bytes\n", strlen(data.op));
	printf("op_key length: %zu bytes\n", bytes_read);
	printf("contribute_hash length: %d bytes\n", SHA256_DIGEST_LENGTH);


	
	// Remove manual hash calculation part, directly sign original data
	EVP_MD_CTX *sign_ctx = EVP_MD_CTX_new();
	if (sign_ctx) {
		EVP_SignInit_ex(sign_ctx, EVP_sha256(), NULL);
		EVP_SignUpdate(sign_ctx, data_to_sign, data_len);  // Pass original data directly
		
		unsigned int sig_len = 0;
		if (EVP_SignFinal(sign_ctx, data.signature, &sig_len, pkey)) {
			printf("Signature generated, length: %u bytes\n", sig_len);
		} else {
			fprintf(stderr, "Error: Signature generation failed\n");
		}
		
		EVP_MD_CTX_free(sign_ctx);
	} else {
		fprintf(stderr, "Error: Could not create signature context\n");
	}
	
	EVP_PKEY_free(pkey);
	
	// Output complete contribute_data structure information
	printf("\n=== contribute_data structure content ===\n");
	printf("RepID: %u\n", data.RepID);
	printf("Operation: %s\n", data.op);
	printf("Public key size: %zu bytes (PEM format)\n", bytes_read);
	
	printf("Public key: %s\n", data.op_key);

	// Reorganize hash output
	printf("Contribute hash size: %zu bytes\n", sizeof(data.contribute_hash));
	printf("Contribute hash (full 32 bytes): ");
	for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		printf("%02x", data.contribute_hash[i]);
		if ((i + 1) % 8 == 0) {
			printf(" "); // Add space every 8 bytes
		}
	}
	printf("\n");

	// Reorganize signature output
	printf("Signature size: %zu bytes\n", sizeof(data.signature));
	printf("Signature (full 256 bytes): ");
	for (int i = 0; i < 256; i++) {
		printf("%02x", data.signature[i]);
		if ((i + 1) % 16 == 0) {
			printf(" "); // Add space every 16 bytes
		}
	}
	printf("\n");
	
	printf("\ncontribute_data structure generation completed!\n");
	// printf("Note: Public key saved in PEM format, including full header and footer identifiers\n");
	
	return data; // Return generated structure
}

// Fix send_contribute_data function, remove Chinese content
static void send_contribute_data(TEEC_Session *sess)
{
    printf("\n=== Send contribute_data to TA ===\n");
    
    // Call gen_contribue_data to generate data
    struct contribute_data data = gen_contribue_data();
    
    // Check if data generation was successful
    if (data.RepID == 0) {
        fprintf(stderr, "Error: Failed to generate contribute_data structure\n");
        return;
    }
    
    printf("\n=== Data to be sent to TA ===\n");
    printf("RepID: %u\n", data.RepID);
    printf("Operation: %s\n", data.op);
    printf("Public key size: %zu bytes\n", sizeof(data.op_key));
    printf("Contribute hash: ");
    for (int i = 0; i < 16; i++) {
        printf("%02x", data.contribute_hash[i]);
    }
    printf("...\n");
    printf("Signature size: %zu bytes\n", sizeof(data.signature));
    
    // Prepare TEEC operation
    TEEC_Operation op = {0};
    TEEC_Result res;
    uint32_t eo;
    
    // Set parameter types: first parameter is input buffer, second is output buffer
    op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
                     TEEC_MEMREF_TEMP_OUTPUT,
                     TEEC_NONE, TEEC_NONE);
    
    // Set input parameter (contribute_data structure)
    op.params[0].tmpref.buffer = &data;
    op.params[0].tmpref.size = sizeof(struct contribute_data);
    
    // Set output parameter (contribute_block structure)
    struct contribute_block response_block;
    op.params[1].tmpref.buffer = &response_block;
    op.params[1].tmpref.size = sizeof(struct contribute_block);
    
    printf("Input buffer size: %zu bytes\n", sizeof(struct contribute_data));
    printf("Output buffer size: %zu bytes\n", sizeof(struct contribute_block));
    
    // Call TA command
    printf("\nSending data to TA...\n");
    res = TEEC_InvokeCommand(sess, TA_ACIPHER_CMD_SEND_CONTRIBUTE_DATA, &op, &eo);
    
    if (res == TEEC_SUCCESS) {
        printf("✓ Data sent successfully!\n");
        printf("TA returned block size: %zu bytes\n", op.params[1].tmpref.size);  // 改为 %zu
        
        if (op.params[1].tmpref.size > 0) {
            printf("\n=== Received contribute_block ===\n");
            
            
            printf("parent_hash: ");
            for (int i = 0; i < 32; i++) {  // 改为32字节
                printf("%02x", response_block.parent_hash[i]);
            }
            printf("\n");
			printf("op: %s\n", response_block.op);

			printf("op_key: ");
            // 先计算实际长度，避免显示未初始化的数据
            size_t actual_key_len = strlen((char*)response_block.op_key);
            for (size_t i = 0; i < actual_key_len; i++) {  // 使用实际长度
                printf("%c", response_block.op_key[i]);
            }
            printf("\n");

            printf("commit_hash: ");
            for (int i = 0; i < 32; i++) {  // 改为32字节
                printf("%02x", response_block.contribute_hash[i]);
            }
            printf("\n");
			
			printf("tee_time: %s\n", response_block.tee_timestamp);
            printf("tee_sig: ");
            for (int i = 0; i < 256; i++) {  // 改为256字节
                printf("%02x", response_block.tee_signature[i]);
            }
        } else {
            printf("✗ TA returned empty data, verification may have failed\n");
        }
    } else {
        fprintf(stderr, "✗ Data sending failed: %#" PRIx32 " (error origin %#" PRIx32 ")\n", res, eo);
        if (res == TEEC_ERROR_SHORT_BUFFER) {
            printf("Need larger output buffer, suggested size: %zu bytes\n", op.params[1].tmpref.size);  // 改为 %zu
        }
    }
    
    printf("\n=== Send completed ===\n");
}

static struct contribute_block process_contribute_data(const struct contribute_data *data)
{
	struct contribute_block resp = (struct contribute_block){0};
	TEEC_Context ctx = {0};
	TEEC_Session sess = {0};
	TEEC_Result res;
	uint32_t eo = 0;
	const TEEC_UUID uuid = TA_ACIPHER_UUID;
	TEEC_Operation op = (TEEC_Operation){0};

	if (!data)
		return resp;

	// 初始化上下文
	res = TEEC_InitializeContext(NULL, &ctx);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "TEEC_InitializeContext failed: %#" PRIx32 "\n", res);
		return resp;
	}

	// 打开会话
	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "TEEC_OpenSession failed: %#" PRIx32 " (origin %#" PRIx32 ")\n", res, eo);
		TEEC_FinalizeContext(&ctx);
		return resp;
	}

	// 参数：输入 contribute_data，输出 contribute_block
	op.paramTypes = TEEC_PARAM_TYPES(TEEC_MEMREF_TEMP_INPUT,
					 TEEC_MEMREF_TEMP_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	op.params[0].tmpref.buffer = (void *)data;
	op.params[0].tmpref.size   = sizeof(struct contribute_data);
	op.params[1].tmpref.buffer = &resp;
	op.params[1].tmpref.size   = sizeof(struct contribute_block);

	// 调用 TA
	res = TEEC_InvokeCommand(&sess, TA_ACIPHER_CMD_SEND_CONTRIBUTE_DATA, &op, &eo);
	if (res != TEEC_SUCCESS) {
		fprintf(stderr, "TEEC_InvokeCommand failed: %#" PRIx32 " (origin %#" PRIx32 ")\n", res, eo);
		resp = (struct contribute_block){0};
	}

	// 清理会话与上下文
	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);

	// 防御性收尾
	resp.op[sizeof(resp.op) - 1] = '\0';
	resp.tee_timestamp[sizeof(resp.tee_timestamp) - 1] = '\0';
	return resp;
}


static void handle_client_request(int client_socket, const char *client_ip) {
    uint32_t opcode;
    ssize_t bytes_received;
    
    // 首先接收操作码
    bytes_received = read(client_socket, &opcode, sizeof(uint32_t));
    if (bytes_received != sizeof(uint32_t)) {
        perror("Failed to receive operation code");
        close(client_socket);
        return;
    }
    
    printf("✓ Received operation code: %u\n", opcode);
    
    // 更新统计信息
    server_stats.total_operations++;
    
    // 根据操作码处理不同的请求
    switch (opcode) {
        case OPCODE_CONTRIBUTE_DATA: {
            printf("\n=== Processing Function 1: Contribute Data ===\n");
            
            struct contribute_data contribute_req;
            struct contribute_block contribute_resp;
            
            // 接收贡献数据
            bytes_received = read(client_socket, &contribute_req, sizeof(struct contribute_data));
            if (bytes_received != sizeof(struct contribute_data)) {
                perror("Failed to receive contribute_data");
                server_stats.error_operations++;
                close(client_socket);
                return;
            }
            
            // 处理贡献数据
            contribute_resp = process_contribute_data(&contribute_req);
            
            // 发送响应数据
            ssize_t bytes_sent = write(client_socket, &contribute_resp, sizeof(struct contribute_block));
            if (bytes_sent != sizeof(struct contribute_block)) {
                perror("Failed to send contribute_block");
                server_stats.error_operations++;
                close(client_socket);
                return;
            }
            
            printf("✓ Sent contribute_block response (%zd bytes)\n", bytes_sent);
            server_stats.success_operations++;
            break;
        }
        default: {
            printf("Unknown operation: %u\n", opcode);
            server_stats.error_operations++;
            break;
        }
    }
}


// int main(int argc, char *argv[])
// {
// 	TEEC_Result res;
// 	uint32_t eo;
// 	TEEC_Context ctx;
// 	TEEC_Session sess;
// 	const TEEC_UUID uuid = TA_ACIPHER_UUID;

// 	if (argc < 2) {
// 		usage(argc, argv);
// 	}

// 	// Initialize TEE context
// 	res = TEEC_InitializeContext(NULL, &ctx);
// 	if (res)
// 		errx(1, "TEEC_InitializeContext(NULL, x): %#" PRIx32, res);

// 	// Open TEE session
// 	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL,
// 			       NULL, &eo);
// 	if (res)
// 		teec_err(res, eo, "TEEC_OpenSession(TEEC_LOGIN_PUBLIC)");

// 	// Parse command and execute
// 	if (strcmp(argv[1], "gen") == 0) {
// 		if (argc != 3) {
// 			warnx("gen command requires key_size parameter");
// 			usage(argc, argv);
// 		}
// 		uint32_t key_size = atoi(argv[2]);
// 		generate_rsa_key(&sess, key_size);
		
// 	} else if (strcmp(argv[1], "sha256") == 0) {
// 		if (argc != 3) {
// 			warnx("sha256 command requires input string parameter");
// 			usage(argc, argv);
// 		}
// 		gen_sha256(&sess, argv[2]);
		
// 	} else if (strcmp(argv[1], "secure_storage_write") == 0) {
// 		if (argc != 4) {
// 			warnx("secure_storage_write command requires object_id and input_str parameters");
// 			usage(argc, argv);
// 		}
// 		secure_storage_write(&sess, argv[2], argv[3]);
		
// 	} else if (strcmp(argv[1], "secure_storage_read") == 0) {
// 		if (argc != 3) {
// 			warnx("secure_storage_read command requires object_id parameter");
// 			usage(argc, argv);
// 		}
// 		secure_storage_read(&sess, argv[2]);
		
// 	} else if (strcmp(argv[1], "secure_storage_delete") == 0) {
// 		if (argc != 3) {
// 			warnx("secure_storage_delete command requires object_id parameter");
// 			usage(argc, argv);
// 		}
// 		secure_storage_delete(&sess, argv[2]);
		
// 	} else if (strcmp(argv[1], "secure_storage_public_key") == 0) {
// 		if (argc != 4) {
// 			warnx("secure_storage_public_key command requires object_id and key_file parameters");
// 			usage(argc, argv);
// 		}
		
// 		// 打开公钥文件
// 		FILE *key_file = fopen(argv[3], "r");
// 		if (!key_file) {
// 			warnx("Failed to open key file: %s", argv[3]);
// 			usage(argc, argv);
// 		}
		
// 		// 读取文件内容
// 		fseek(key_file, 0, SEEK_END);
// 		long file_size = ftell(key_file);
// 		fseek(key_file, 0, SEEK_SET);
		
// 		if (file_size <= 0) {
// 			warnx("Error: Invalid file size for %s", argv[3]);
// 			fclose(key_file);
// 			usage(argc, argv);
// 		}
		
// 		// 分配缓冲区并读取文件内容
// 		char *key_data = malloc(file_size + 1);
// 		if (!key_data) {
// 			warnx("Error: Cannot allocate memory for key data");
// 			fclose(key_file);
// 			usage(argc, argv);
// 		}
		
// 		size_t bytes_read = fread(key_data, 1, file_size, key_file);
// 		key_data[bytes_read] = '\0';
		
// 		printf("key_data: %s\n", key_data);
// 		// 关闭文件
// 		fclose(key_file);
		
// 		// 调用 secure_storage_write 函数将公钥内容写入安全存储
// 		// argv[2] 是 object_id，argv[3] 是 key_file
// 		secure_storage_write(&sess, argv[2], key_data);
		
// 		// 释放内存
// 		free(key_data);
// 	} else if (strcmp(argv[1], "test_ta_fun") == 0) {
// 		if (argc != 3) {
// 			warnx("test_ta_fun command requires random_size parameter");
// 			usage(argc, argv);
// 		}
// 		uint32_t random_size = atoi(argv[2]);
// 		test_ta_fun(&sess, random_size);
		
// 	} else if (strcmp(argv[1], "gen_contribute_data") == 0) {
// 		gen_contribue_data();
		
// 	} else if (strcmp(argv[1], "send_contribute_data") == 0) {
// 		send_contribute_data(&sess);  // Only pass sess parameter
// 	} else {
// 		warnx("Unknown command: %s", argv[1]);
// 		usage(argc, argv);
// 	}

// 	// Cleanup
// 	TEEC_CloseSession(&sess);
// 	TEEC_FinalizeContext(&ctx);

// 	return 0;
// }

int main() {
    int server_fd, new_socket;
    struct sockaddr_in address;
    int addrlen = sizeof(address);
    int port = 9100;
    int opt = 1;
    
    // 初始化随机数种子和服务器统计信息
    srand(time(NULL));
    server_stats.start_time = time(NULL);
    
    printf("=== Multi-Operation Server Starting ===\n");
    printf("Supported operations:\n");
    printf("  1 - Contribute Data\n");

    // 创建 socket
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd == 0) {
        perror("Socket creation failed");
        exit(EXIT_FAILURE);
    }

    // 设置 socket 选项，允许地址重用
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
        perror("Setsockopt failed");
        exit(EXIT_FAILURE);
    }

    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;  // 监听所有网络接口
    address.sin_port = htons(port);

    // 绑定 socket
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        exit(EXIT_FAILURE);
    }

    if (listen(server_fd, 3) < 0) {
        perror("Listen failed");
        exit(EXIT_FAILURE);
    }

    printf("Server is listening on port %d...\n", port);
    printf("Waiting for client requests...\n");

    while(1) {
        new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen);
        if (new_socket < 0) {
            perror("Accept failed");
            continue;
        }

        // 打印客户端IP地址
        char client_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &address.sin_addr, client_ip, INET_ADDRSTRLEN);
        printf("\n=== New connection from: %s ===\n", client_ip);

        // 处理客户端请求
        handle_client_request(new_socket, client_ip);

        close(new_socket);
        printf("=== Connection closed ===\n");
    }

    close(server_fd);
    return 0;
}