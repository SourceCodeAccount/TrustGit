#include "optee_rsa_sets.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/bn.h>


// 解析和显示RSA密钥数据的函数
void parse_and_display_rsa_key(const uint8_t *key_buffer, size_t buffer_size)
{
	if (!key_buffer || buffer_size == 0) {
		printf("Invalid key buffer\n");
		return;
	}

	printf("\n=== RSA Key Details ===\n");
	printf("Total buffer size: %zu bytes\n\n", buffer_size);

	size_t offset = 0;
	uint32_t total_key_bits = 0;

	// 创建字段信息结构，用于后续统计
	struct {
		uint8_t id;
		const char *name;
		const char *description;
		uint32_t size;
		uint8_t *data;
	} fields[8] = {0};
	uint32_t field_index = 0;

	while (offset < buffer_size) {
		if (offset + 5 > buffer_size) {
			printf("Error: Buffer too small for field header\n");
			break;
		}

		// 读取字段标识
		uint8_t field_id = key_buffer[offset++];
		
		// 读取字段长度
		uint32_t field_length;
		memcpy(&field_length, key_buffer + offset, sizeof(field_length));
		offset += 4;

		if (offset + field_length > buffer_size) {
			printf("Error: Field data exceeds buffer size\n");
			break;
		}

		// 存储字段信息
		if (field_index < 8) {
			fields[field_index].id = field_id;
			fields[field_index].size = field_length;
			fields[field_index].data = (uint8_t*)(key_buffer + offset);
			
			// 设置字段名称和描述
			switch (field_id) {
			case RSA_FIELD_MODULUS:
				fields[field_index].name = "Modulus (N)";
				fields[field_index].description = "RSA modulus, product of two primes";
				total_key_bits = field_length * 8;
				break;
			case RSA_FIELD_PUB_EXPONENT:
				fields[field_index].name = "Public Exponent (E)";
				fields[field_index].description = "Public exponent, usually 65537";
				break;
			case RSA_FIELD_PRIV_EXPONENT:
				fields[field_index].name = "Private Exponent (D)";
				fields[field_index].description = "Private exponent, d = e^(-1) mod φ(n)";
				break;
			case RSA_FIELD_PRIME1:
				fields[field_index].name = "Prime Factor 1 (P)";
				fields[field_index].description = "First prime factor of modulus";
				break;
			case RSA_FIELD_PRIME2:
				fields[field_index].name = "Prime Factor 2 (Q)";
				fields[field_index].description = "Second prime factor of modulus";
				break;
			case RSA_FIELD_EXPONENT1:
				fields[field_index].name = "Exponent 1";
				fields[field_index].description = "d mod (p-1) for CRT optimization";
				break;
			case RSA_FIELD_EXPONENT2:
				fields[field_index].name = "Exponent 2";
				fields[field_index].description = "d mod (q-1) for CRT optimization";
				break;
			case RSA_FIELD_COEFFICIENT:
				fields[field_index].name = "Coefficient";
				fields[field_index].description = "q^(-1) mod p for CRT optimization";
				break;
			default:
				fields[field_index].name = "Unknown Field";
				fields[field_index].description = "Unknown RSA parameter";
				break;
			}
			field_index++;
		}

		offset += field_length;
	}

	// 显示密钥概览
	printf(" RSA Key Overview:\n");
	printf("   Key Size: %u bits\n", total_key_bits);
	printf("   Parameters: %u fields\n", field_index);
	printf("   Format: [ID][Length][Data] for each field\n\n");

	// 显示所有字段的详细信息
	printf("📋 Detailed Parameters:\n");
	for (uint32_t i = 0; i < field_index; i++) {
		printf("\n--- Field %u ---\n", i + 1);
		printf("ID: 0x%02x\n", fields[i].id);
		printf("Name: %s\n", fields[i].name);
		printf("Description: %s\n", fields[i].description);
		printf("Size: %u bytes (%u bits)\n", fields[i].size, fields[i].size * 8);
		
		// 显示数据的完整十六进制内容
		printf("Data (hex):\n");
		for (uint32_t j = 0; j < fields[i].size; j++) {
			if (j > 0 && j % 16 == 0) {
				printf("\n");
			}
			printf("%02x ", fields[i].data[j]);
		}
		printf("\n");

		// 显示数据的十进制表示（如果大小合适）
		if (fields[i].size <= 8) {
			printf("Data (decimal): ");
			uint64_t decimal_value = 0;
			for (uint32_t j = 0; j < fields[i].size; j++) {
				decimal_value = (decimal_value << 8) | fields[i].data[j];
			}
			printf("%" PRIu64 "\n", decimal_value);
		}

		// 显示数据的二进制表示（如果大小合适）
		if (fields[i].size <= 4) {
			printf("Data (binary): ");
			uint32_t binary_value = 0;
			for (uint32_t j = 0; j < fields[i].size; j++) {
				binary_value = (binary_value << 8) | fields[i].data[j];
			}
			for (int bit = 31; bit >= 0; bit--) {
				if (bit < (int)(32 - fields[i].size * 8)) {
					printf(" ");
				} else {
					printf("%d", (binary_value >> bit) & 1);
				}
			}
			printf("\n");
		}
	}

	// 显示统计信息
	printf("\n📊 Statistics:\n");
	printf("   Total data size: %zu bytes\n", buffer_size);
	printf("   Header overhead: %u bytes (%u fields × 5 bytes)\n", 
	       (unsigned int)(field_index * 5), field_index);
	printf("   Actual key data: %zu bytes\n", buffer_size - field_index * 5);
	printf("   Average field size: %.1f bytes\n", 
	       field_index > 0 ? (float)(buffer_size - field_index * 5) / field_index : 0.0f);

	printf("\n=== End of RSA Key Analysis ===\n");
}

// 解析RSA密钥缓冲区到结构体
int parse_rsa_key_buffer(const uint8_t *key_buffer, size_t buffer_size, 
                         struct rsa_key_components *key)
{
	if (!key_buffer || !key || buffer_size == 0) {
		return -1;
	}

	// 初始化结构体
	memset(key, 0, sizeof(struct rsa_key_components));

	size_t offset = 0;
	uint32_t parsed_fields = 0;

	while (offset < buffer_size) {
		if (offset + 5 > buffer_size) {
			printf("Error: Buffer too small for field header\n");
			return -1;
		}

		// 读取字段标识
		uint8_t field_id = key_buffer[offset++];
		
		// 读取字段长度
		uint32_t field_length;
		memcpy(&field_length, key_buffer + offset, sizeof(field_length));
		offset += 4;

		if (offset + field_length > buffer_size) {
			printf("Error: Field data exceeds buffer size\n");
			return -1;
		}

		// 根据字段ID存储数据
		switch (field_id) {
		case RSA_FIELD_MODULUS:
			key->modulus = malloc(field_length);
			if (key->modulus) {
				memcpy(key->modulus, key_buffer + offset, field_length);
				key->modulus_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_PUB_EXPONENT:
			key->public_exponent = malloc(field_length);
			if (key->public_exponent) {
				memcpy(key->public_exponent, key_buffer + offset, field_length);
				key->public_exponent_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_PRIV_EXPONENT:
			key->private_exponent = malloc(field_length);
			if (key->private_exponent) {
				memcpy(key->private_exponent, key_buffer + offset, field_length);
				key->private_exponent_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_PRIME1:
			key->prime1 = malloc(field_length);
			if (key->prime1) {
				memcpy(key->prime1, key_buffer + offset, field_length);
				key->prime1_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_PRIME2:
			key->prime2 = malloc(field_length);
			if (key->prime2) {
				memcpy(key->prime2, key_buffer + offset, field_length);
				key->prime2_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_EXPONENT1:
			key->exponent1 = malloc(field_length);
			if (key->exponent1) {
				memcpy(key->exponent1, key_buffer + offset, field_length);
				key->exponent1_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_EXPONENT2:
			key->exponent2 = malloc(field_length);
			if (key->exponent2) {
				memcpy(key->exponent2, key_buffer + offset, field_length);
				key->exponent2_len = field_length;
				parsed_fields++;
			}
			break;
		case RSA_FIELD_COEFFICIENT:
			key->coefficient = malloc(field_length);
			if (key->coefficient) {
				memcpy(key->coefficient, key_buffer + offset, field_length);
				key->coefficient_len = field_length;
				parsed_fields++;
			}
			break;
		default:
			printf("Warning: Unknown field ID 0x%02x\n", field_id);
			break;
		}

		offset += field_length;
	}

	printf("Parsed %u RSA key fields\n", parsed_fields);
	return (parsed_fields >= 8) ? 0 : -1; // 需要至少8个字段
}

// 释放RSA密钥组件内存
void free_rsa_key_components(struct rsa_key_components *key)
{
	if (!key) return;
	
	free(key->modulus);
	free(key->public_exponent);
	free(key->private_exponent);
	free(key->prime1);
	free(key->prime2);
	free(key->exponent1);
	free(key->exponent2);
	free(key->coefficient);
	
	memset(key, 0, sizeof(struct rsa_key_components));
}

// RSA密钥转换为PKCS#8格式
int rsa_key_revert_to_pkcs8(const uint8_t *key_buffer, size_t buffer_size)
{
	struct rsa_key_components key_comp = {0};
	RSA *rsa = NULL;
	EVP_PKEY *pkey = NULL;
	BIO *bio = NULL;
	int ret = -1;

	printf("\n=== Converting RSA Key to PKCS#8 PEM Format ===\n");

	// 解析密钥缓冲区
	if (parse_rsa_key_buffer(key_buffer, buffer_size, &key_comp) != 0) {
		printf("Failed to parse RSA key buffer\n");
		goto cleanup;
	}

	// 创建OpenSSL RSA结构体
	rsa = RSA_new();
	if (!rsa) {
		printf("Failed to create RSA structure\n");
		goto cleanup;
	}

	// 设置RSA参数 - 使用正确的OpenSSL API
	BIGNUM *n = NULL, *e = NULL, *d = NULL;
	BIGNUM *p = NULL, *q = NULL;
	BIGNUM *dmp1 = NULL, *dmq1 = NULL, *iqmp = NULL;

	// 创建BIGNUM对象
	if (key_comp.modulus && key_comp.modulus_len > 0) {
		n = BN_bin2bn(key_comp.modulus, key_comp.modulus_len, NULL);
		if (!n) {
			printf("Failed to create modulus BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.public_exponent && key_comp.public_exponent_len > 0) {
		e = BN_bin2bn(key_comp.public_exponent, key_comp.public_exponent_len, NULL);
		if (!e) {
			printf("Failed to create public exponent BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.private_exponent && key_comp.private_exponent_len > 0) {
		d = BN_bin2bn(key_comp.private_exponent, key_comp.private_exponent_len, NULL);
		if (!d) {
			printf("Failed to create private exponent BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.prime1 && key_comp.prime1_len > 0) {
		p = BN_bin2bn(key_comp.prime1, key_comp.prime1_len, NULL);
		if (!p) {
			printf("Failed to create prime1 BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.prime2 && key_comp.prime2_len > 0) {
		q = BN_bin2bn(key_comp.prime2, key_comp.prime2_len, NULL);
		if (!q) {
			printf("Failed to create prime2 BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.exponent1 && key_comp.exponent1_len > 0) {
		dmp1 = BN_bin2bn(key_comp.exponent1, key_comp.exponent1_len, NULL);
		if (!dmp1) {
			printf("Failed to create exponent1 BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.exponent2 && key_comp.exponent2_len > 0) {
		dmq1 = BN_bin2bn(key_comp.exponent2, key_comp.exponent2_len, NULL);
		if (!dmq1) {
			printf("Failed to create exponent2 BIGNUM\n");
			goto cleanup;
		}
	}

	if (key_comp.coefficient && key_comp.coefficient_len > 0) {
		iqmp = BN_bin2bn(key_comp.coefficient, key_comp.coefficient_len, NULL);
		if (!iqmp) {
			printf("Failed to create coefficient BIGNUM\n");
			goto cleanup;
		}
	}

	// 使用正确的OpenSSL API设置RSA参数
	if (RSA_set0_key(rsa, n, e, d) != 1) {
		printf("Failed to set RSA key parameters\n");
		goto cleanup;
	}

	if (RSA_set0_factors(rsa, p, q) != 1) {
		printf("Failed to set RSA factors\n");
		goto cleanup;
	}

	if (RSA_set0_crt_params(rsa, dmp1, dmq1, iqmp) != 1) {
		printf("Failed to set RSA CRT parameters\n");
		goto cleanup;
	}

	// 验证RSA密钥
	if (RSA_check_key(rsa) != 1) {
		printf("Warning: RSA key validation failed\n");
	}

	// 创建EVP_PKEY
	pkey = EVP_PKEY_new();
	if (!pkey) {
		printf("Failed to create EVP_PKEY\n");
		goto cleanup;
	}

	if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
		printf("Failed to assign RSA to EVP_PKEY\n");
		goto cleanup;
	}
	rsa = NULL; // EVP_PKEY_assign_RSA会接管RSA对象

	// 输出私钥PEM格式
	printf("\n--- Private Key (PKCS#8) ---\n");
	bio = BIO_new_fp(stdout, BIO_NOCLOSE);
	if (bio) {
		if (PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL) == 1) {
			printf("\nPrivate key written successfully\n");
		} else {
			printf("Failed to write private key\n");
		}
		BIO_free(bio);
	}

    FILE *priv_key_file = fopen("private_key.pem", "w");
	if (priv_key_file) {
		BIO *bio_file = BIO_new_fp(priv_key_file, BIO_CLOSE);
		if (bio_file) {
			if (PEM_write_bio_PrivateKey(bio_file, pkey, NULL, NULL, 0, NULL, NULL) == 1) {
				printf("Private key saved to file: private_key.pem\n");
			} else {
				printf("Failed to write private key to file\n");
			}
			BIO_free(bio_file);
		} else {
			fclose(priv_key_file);
		}
	} else {
		printf("Failed to create private key file\n");
	}

	// 输出公钥PEM格式
	printf("\n--- Public Key (PKCS#8) ---\n");
	bio = BIO_new_fp(stdout, BIO_NOCLOSE);
	if (bio) {
		if (PEM_write_bio_PUBKEY(bio, pkey) == 1) {
			printf("\nPublic key written successfully\n");
		} else {
			printf("Failed to write public key\n");
		}
		BIO_free(bio);
	}

     // 保存公钥到文件
	FILE *pub_key_file = fopen("public_key.pem", "w");
	if (pub_key_file) {
		BIO *bio_file = BIO_new_fp(pub_key_file, BIO_CLOSE);
		if (bio_file) {
			if (PEM_write_bio_PUBKEY(bio_file, pkey) == 1) {
				printf("Public key saved to file: public_key.pem\n");
			} else {
				printf("Failed to write public key to file\n");
			}
			BIO_free(bio_file);
		} else {
			fclose(pub_key_file);
		}
	} else {
		printf("Failed to create public key file\n");
	}

	ret = 0;

cleanup:
	// 清理BIGNUM对象（RSA_set0_*函数会接管这些对象）
	if (rsa) RSA_free(rsa);
	if (pkey) EVP_PKEY_free(pkey);
	free_rsa_key_components(&key_comp);
	
	printf("=== PKCS#8 Conversion Complete ===\n");
	return ret;
}

