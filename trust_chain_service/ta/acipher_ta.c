/*
 * Copyright (c) 2018, Linaro Limited
 */

#include <inttypes.h>
#include <string.h>
#include <stdio.h>
#include <tee_internal_api.h>

#include <tee_internal_api_extensions.h>
#include "acipher_ta.h"
#include "trust_git_tool_funs.h"




struct acipher {
	TEE_ObjectHandle key;
};



static TEE_Result cmd_gen_key(struct acipher *state, uint32_t pt,
			      TEE_Param params[TEE_NUM_PARAMS])
{
	TEE_Result res;
	uint32_t key_size;
	TEE_ObjectHandle key;
	const uint32_t key_type = TEE_TYPE_RSA_KEYPAIR;
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
						TEE_PARAM_TYPE_MEMREF_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);
	uint8_t *buffer;
	uint32_t buffer_size;
	size_t offset;
	uint32_t modulus_size, pub_exp_size, priv_exp_size;
	uint32_t factor1_size, factor2_size, exp1_size, exp2_size, coeff_size;

	if (pt != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	key_size = params[0].value.a;

	// 生成RSA密钥对
	res = TEE_AllocateTransientObject(key_type, key_size, &key);
	if (res) {
		EMSG("TEE_AllocateTransientObject(%#" PRIx32 ", %" PRId32 "): %#" PRIx32, key_type, key_size, res);
		return res;
	}

	res = TEE_GenerateKey(key, key_size, NULL, 0);
	if (res) {
		EMSG("TEE_GenerateKey(%" PRId32 "): %#" PRIx32, key_size, res);
		TEE_FreeTransientObject(key);
		return res;
	}

	// 保存生成的密钥到状态中
	TEE_FreeTransientObject(state->key);
	state->key = key;

	// 检查是否为第一次调用（获取缓冲区大小）
	if (params[1].memref.buffer == NULL || params[1].memref.size == 0) {
		// 计算所需的总缓冲区大小
		uint32_t total_size = 0;
		uint32_t temp_size = 0;
		uint32_t field_header_size = 5; // 标识(1) + 长度(4)
		
		// 获取各个RSA参数的大小
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_MODULUS, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PUBLIC_EXPONENT, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIVATE_EXPONENT, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIME1, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIME2, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_EXPONENT1, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_EXPONENT2, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_COEFFICIENT, NULL, &temp_size);
		if (res == TEE_ERROR_SHORT_BUFFER) {
			total_size += field_header_size + temp_size;
		}
		
		// 设置输出缓冲区大小
		params[1].memref.size = total_size;
		EMSG("Total RSA key size: %" PRIu32 " bytes", total_size);
		
		return TEE_ERROR_SHORT_BUFFER; // 告诉CA需要更大的缓冲区
	}

	// 第二次调用：实际导出数据
	EMSG("Exporting RSA key data...");
	
	buffer = params[1].memref.buffer;
	buffer_size = params[1].memref.size;
	offset = 0;
	
	// 字段标识定义
	#define RSA_FIELD_MODULUS        0x01
	#define RSA_FIELD_PUB_EXPONENT   0x02
	#define RSA_FIELD_PRIV_EXPONENT  0x03
	#define RSA_FIELD_PRIME1         0x04
	#define RSA_FIELD_PRIME2         0x05
	#define RSA_FIELD_EXPONENT1      0x06
	#define RSA_FIELD_EXPONENT2      0x07
	#define RSA_FIELD_COEFFICIENT    0x08
	
	// 导出模数
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_MODULUS, NULL, &modulus_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + modulus_size <= buffer_size) {
			// 写入字段标识
			buffer[offset++] = RSA_FIELD_MODULUS;
			// 写入长度（使用memcpy避免对齐问题）
			memcpy(buffer + offset, &modulus_size, sizeof(modulus_size));
			offset += 4;
			// 写入数据
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_MODULUS, buffer + offset, &modulus_size);
			if (res == TEE_SUCCESS) {
				offset += modulus_size;
				EMSG("Exported modulus: %" PRIu32 " bytes", modulus_size);
			}
		}
	}
	
	// 导出公钥指数
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PUBLIC_EXPONENT, NULL, &pub_exp_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + pub_exp_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_PUB_EXPONENT;
			memcpy(buffer + offset, &pub_exp_size, sizeof(pub_exp_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PUBLIC_EXPONENT, buffer + offset, &pub_exp_size);
			if (res == TEE_SUCCESS) {
				offset += pub_exp_size;
				EMSG("Exported public exponent: %" PRIu32 " bytes", pub_exp_size);
			}
		}
	}
	
	// 导出私钥指数
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIVATE_EXPONENT, NULL, &priv_exp_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + priv_exp_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_PRIV_EXPONENT;
			memcpy(buffer + offset, &priv_exp_size, sizeof(priv_exp_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIVATE_EXPONENT, buffer + offset, &priv_exp_size);
			if (res == TEE_SUCCESS) {
				offset += priv_exp_size;
				EMSG("Exported private exponent: %" PRIu32 " bytes", priv_exp_size);
			}
		}
	}
	
	// 导出素数因子p
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIME1, NULL, &factor1_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + factor1_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_PRIME1;
			memcpy(buffer + offset, &factor1_size, sizeof(factor1_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIME1, buffer + offset, &factor1_size);
			if (res == TEE_SUCCESS) {
				offset += factor1_size;
				EMSG("Exported factor1: %" PRIu32 " bytes", factor1_size);
			}
		}
	}
	
	// 导出素数因子q
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIME2, NULL, &factor2_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + factor2_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_PRIME2;
			memcpy(buffer + offset, &factor2_size, sizeof(factor2_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_PRIME2, buffer + offset, &factor2_size);
			if (res == TEE_SUCCESS) {
				offset += factor2_size;
				EMSG("Exported factor2: %" PRIu32 " bytes", factor2_size);
			}
		}
	}
	
	// 导出指数1
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_EXPONENT1, NULL, &exp1_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + exp1_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_EXPONENT1;
			memcpy(buffer + offset, &exp1_size, sizeof(exp1_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_EXPONENT1, buffer + offset, &exp1_size);
			if (res == TEE_SUCCESS) {
				offset += exp1_size;
				EMSG("Exported exponent1: %" PRIu32 " bytes", exp1_size);
			}
		}
	}
	
	// 导出指数2
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_EXPONENT2, NULL, &exp2_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + exp2_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_EXPONENT2;
			memcpy(buffer + offset, &exp2_size, sizeof(exp2_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_EXPONENT2, buffer + offset, &exp2_size);
			if (res == TEE_SUCCESS) {
				offset += exp2_size;
				EMSG("Exported exponent2: %" PRIu32 " bytes", exp2_size);
			}
		}
	}
	
	// 导出系数
	res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_COEFFICIENT, NULL, &coeff_size);
	if (res == TEE_ERROR_SHORT_BUFFER) {
		if (offset + 5 + coeff_size <= buffer_size) {
			buffer[offset++] = RSA_FIELD_COEFFICIENT;
			memcpy(buffer + offset, &coeff_size, sizeof(coeff_size));
			offset += 4;
			res = TEE_GetObjectBufferAttribute(key, TEE_ATTR_RSA_COEFFICIENT, buffer + offset, &coeff_size);
			if (res == TEE_SUCCESS) {
				offset += coeff_size;
				EMSG("Exported coefficient: %" PRIu32 " bytes", coeff_size);
			}
		}
	}
	
	// 设置实际导出的数据大小
	params[1].memref.size = offset;
	EMSG("Successfully exported RSA key: %zu bytes", offset);
	
	return TEE_SUCCESS;
}

static TEE_Result cmd_gen_sha256(struct acipher *state __unused, uint32_t pt,
			         TEE_Param params[TEE_NUM_PARAMS])
{
	TEE_Result res;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	uint8_t *input_buffer;
	uint32_t input_size;
	uint8_t *hash_buffer;
	uint32_t hash_size;
	const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
						TEE_PARAM_TYPE_MEMREF_OUTPUT,
						TEE_PARAM_TYPE_NONE,
						TEE_PARAM_TYPE_NONE);

	// 检查参数类型
	if (pt != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	// 获取输入数据
	input_buffer = params[0].memref.buffer;
	input_size = params[0].memref.size;

	// 检查输入数据
	if (!input_buffer || input_size == 0) {
		EMSG("Invalid input buffer for SHA256");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	EMSG("SHA256: Input data size: %" PRIu32 " bytes", input_size);

	// 检查是否为第一次调用（获取哈希值大小）
	if (params[1].memref.buffer == NULL || params[1].memref.size == 0) {
		// SHA256哈希值固定为32字节
		params[1].memref.size = 32;
		EMSG("SHA256: Required output buffer size: 32 bytes");
		return TEE_ERROR_SHORT_BUFFER;
	}

	// 第二次调用：计算实际哈希值
	EMSG("SHA256: Computing hash...");
	
	hash_buffer = params[1].memref.buffer;
	hash_size = params[1].memref.size;

	// 检查输出缓冲区大小
	if (hash_size < 32) {
		EMSG("SHA256: Output buffer too small, need 32 bytes, got %" PRIu32, hash_size);
		return TEE_ERROR_BAD_PARAMETERS;
	}

	// 创建哈希操作
	res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
	if (res) {
		EMSG("TEE_AllocateOperation(SHA256): %#" PRIx32, res);
		return res;
	}

	// 计算哈希值 - 使用正确的OP-TEE API
	res = TEE_DigestDoFinal(op, input_buffer, input_size, hash_buffer, &hash_size);
	if (res) {
		EMSG("TEE_DigestDoFinal(SHA256): %#" PRIx32, res);
		goto cleanup;
	}

	// 设置实际输出的哈希值大小
	params[1].memref.size = hash_size;
	EMSG("SHA256: Hash computed successfully, size: %" PRIu32 " bytes", hash_size);

	// 显示哈希值的前几个字节（用于调试）
	EMSG("SHA256: Hash (first 8 bytes): %02x %02x %02x %02x %02x %02x %02x %02x",
	     hash_buffer[0], hash_buffer[1], hash_buffer[2], hash_buffer[3],
	     hash_buffer[4], hash_buffer[5], hash_buffer[6], hash_buffer[7]);

	res = TEE_SUCCESS;

cleanup:
	if (op != TEE_HANDLE_NULL)
		TEE_FreeOperation(op);

	return res;
}

static TEE_Result delete_object(uint32_t param_types, TEE_Param params[4])
{
	const uint32_t exp_param_types =
		TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				TEE_PARAM_TYPE_NONE,
				TEE_PARAM_TYPE_NONE,
				TEE_PARAM_TYPE_NONE);
	TEE_ObjectHandle object;
	TEE_Result res;
	char *obj_id;
	size_t obj_id_sz;

	/*
	 * Safely get the invocation parameters
	 */
	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;

	obj_id_sz = params[0].memref.size;
	obj_id = TEE_Malloc(obj_id_sz, 0);
	if (!obj_id)
		return TEE_ERROR_OUT_OF_MEMORY;

	TEE_MemMove(obj_id, params[0].memref.buffer, obj_id_sz);

	/*
	 * Check object exists and delete it
	 */
	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					TEE_DATA_FLAG_ACCESS_READ |
					TEE_DATA_FLAG_ACCESS_WRITE_META, /* we must be allowed to delete it */
					&object);
	if (res != TEE_SUCCESS) {
		EMSG("Failed to open persistent object, res=0x%08x", res);
		TEE_Free(obj_id);
		return res;
	}

	TEE_CloseAndDeletePersistentObject1(object);
	TEE_Free(obj_id);

	return res;
}

static TEE_Result create_raw_object(uint32_t param_types, TEE_Param params[4])
{
	const uint32_t exp_param_types =
		TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				TEE_PARAM_TYPE_MEMREF_INPUT,
				TEE_PARAM_TYPE_NONE,
				TEE_PARAM_TYPE_NONE);
	TEE_ObjectHandle object;
	TEE_Result res;
	char *obj_id;
	size_t obj_id_sz;
	char *data;
	size_t data_sz;
	uint32_t obj_data_flag;

	/*
	 * Safely get the invocation parameters
	 */
	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;

	obj_id_sz = params[0].memref.size;
	obj_id = TEE_Malloc(obj_id_sz, 0);
	if (!obj_id)
		return TEE_ERROR_OUT_OF_MEMORY;

	TEE_MemMove(obj_id, params[0].memref.buffer, obj_id_sz);

	data_sz = params[1].memref.size;
	data = TEE_Malloc(data_sz, 0);
	if (!data)
		return TEE_ERROR_OUT_OF_MEMORY;
	TEE_MemMove(data, params[1].memref.buffer, data_sz);

	/*
	 * Create object in secure storage and fill with data
	 */
	obj_data_flag = TEE_DATA_FLAG_ACCESS_READ |		/* we can later read the oject */
			TEE_DATA_FLAG_ACCESS_WRITE |		/* we can later write into the object */
			TEE_DATA_FLAG_ACCESS_WRITE_META |	/* we can later destroy or rename the object */
			TEE_DATA_FLAG_OVERWRITE;		/* destroy existing object of same ID */

	res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					obj_data_flag,
					TEE_HANDLE_NULL,
					NULL, 0,		/* we may not fill it right now */
					&object);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_CreatePersistentObject failed 0x%08x", res);
		TEE_Free(obj_id);
		TEE_Free(data);
		return res;
	}

	res = TEE_WriteObjectData(object, data, data_sz);
	if (res != TEE_SUCCESS) {
		EMSG("TEE_WriteObjectData failed 0x%08x", res);
		TEE_CloseAndDeletePersistentObject1(object);
	} else {
		TEE_CloseObject(object);
	}
	TEE_Free(obj_id);
	TEE_Free(data);
	return res;
}

static TEE_Result read_raw_object(uint32_t param_types, TEE_Param params[4])
{
	const uint32_t exp_param_types =
		TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
				TEE_PARAM_TYPE_MEMREF_OUTPUT,
				TEE_PARAM_TYPE_NONE,
				TEE_PARAM_TYPE_NONE);
	TEE_ObjectHandle object;
	TEE_ObjectInfo object_info;
	TEE_Result res;
	uint32_t read_bytes;
	char *obj_id;
	size_t obj_id_sz;
	char *data;
	size_t data_sz;

	/*
	 * Safely get the invocation parameters
	 */
	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;

	obj_id_sz = params[0].memref.size;
	obj_id = TEE_Malloc(obj_id_sz, 0);
	if (!obj_id)
		return TEE_ERROR_OUT_OF_MEMORY;

	TEE_MemMove(obj_id, params[0].memref.buffer, obj_id_sz);

	data_sz = params[1].memref.size;
	data = TEE_Malloc(data_sz, 0);
	if (!data)
		return TEE_ERROR_OUT_OF_MEMORY;

	/*
	 * Check the object exist and can be dumped into output buffer
	 * then dump it.
	 */
	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					TEE_DATA_FLAG_ACCESS_READ |
					TEE_DATA_FLAG_SHARE_READ,
					&object);
	if (res != TEE_SUCCESS) {
		EMSG("Failed to open persistent object, res=0x%08x", res);
		TEE_Free(obj_id);
		TEE_Free(data);
		return res;
	}

	res = TEE_GetObjectInfo1(object, &object_info);
	if (res != TEE_SUCCESS) {
		EMSG("Failed to create persistent object, res=0x%08x", res);
		goto exit;
	}

	if (object_info.dataSize > data_sz) {
		/*
		 * Provided buffer is too short.
		 * Return the expected size together with status "short buffer"
		 */
		params[1].memref.size = object_info.dataSize;
		res = TEE_ERROR_SHORT_BUFFER;
		goto exit;
	}

	res = TEE_ReadObjectData(object, data, object_info.dataSize,
				 &read_bytes);
	if (res == TEE_SUCCESS)
		TEE_MemMove(params[1].memref.buffer, data, read_bytes);
	if (res != TEE_SUCCESS || read_bytes != object_info.dataSize) {
		EMSG("TEE_ReadObjectData failed 0x%08x, read %" PRIu32 " over %u",
				res, read_bytes, object_info.dataSize);
		goto exit;
	}

	/* Return the number of byte effectively filled */
	params[1].memref.size = read_bytes;
exit:
	TEE_CloseObject(object);
	TEE_Free(obj_id);
	TEE_Free(data);
	return res;
}




// 修改get_ree_system_time_string函数，返回动态分配的内存
static char* get_ree_system_time_string(void)
{
    TEE_Time current_time;
    char *time_str = NULL;  // 改为动态分配
    uint32_t total_seconds, days, hours, minutes, seconds;
    uint32_t years, months, month_days;
    uint32_t remaining_days;
    uint32_t days_in_month[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    uint32_t date;
    int i;
    
    // 获取REE侧当前系统时间
    TEE_GetREETime(&current_time);
    
    // 分配内存
    time_str = TEE_Malloc(256, 0);
    if (!time_str) {
        EMSG("get_ree_system_time_string: Failed to allocate memory");
        return NULL;
    }
    
    // 计算可读的时间格式
    total_seconds = current_time.seconds;
    
    // 计算年
    years = 1970 + (total_seconds / (365 * 24 * 3600));
    remaining_days = (total_seconds % (365 * 24 * 3600)) / (24 * 3600);
    
    // 计算月
    months = 1;
    for (i = 0; i < 12; i++) {
        if (remaining_days < days_in_month[i]) {
            break;
        }
        remaining_days -= days_in_month[i];
        months++;
    }
    
    // 计算日
    month_days = remaining_days + 1;
    
    // 计算时、分、秒
    hours = (total_seconds % (24 * 3600)) / 3600 + 8;
    minutes = (total_seconds % 3600) / 60;
    seconds = total_seconds % 60;
    
    // 格式化时间字符串
    snprintf(time_str, 256, "%04u-%02u-%02u %02u:%02u:%02u", 
             years, months, month_days, hours, minutes, seconds);
    
    return time_str;  // 返回动态分配的内存
}

// 修改后的函数，没有输入参数，返回4字节整数
static uint32_t generate_random_4byte_integer(void)
{
	uint8_t random_buffer[4];  // 需要4字节的随机数
	uint32_t result = 0;
	
	// 生成4字节随机数
	TEE_GenerateRandom(random_buffer, 4);
	
	// 将4个字节组合成32位整数（大端序）
	result = (random_buffer[0] << 24) |      // 最高字节
	         (random_buffer[1] << 16) |      // 次高字节
	         (random_buffer[2] << 8) |       // 次低字节
	         (random_buffer[3]);             // 最低字节
	
	return result;
}

// 新增SHA256计算函数，输入(string)，返回计算出的SHA256哈希值（二进制格式）
static uint8_t* cal_sha256(const char *string)
{
	TEE_Result res;
	TEE_OperationHandle op = TEE_HANDLE_NULL;
	uint8_t *hash_buffer = NULL;
	uint32_t hash_size = 32; // SHA256固定为32字节

	// 检查输入参数
	if (!string) {
		EMSG("cal_sha256: Invalid string parameter");
		return NULL;
	}

	// EMSG("cal_sha256: Input string: '%s' (length: %zu)", string, strlen(string));

	// 分配哈希缓冲区
	hash_buffer = TEE_Malloc(hash_size, 0);
	if (!hash_buffer) {
		EMSG("cal_sha256: Failed to allocate memory for hash buffer");
		return NULL;
	}

	// 创建SHA256哈希操作
	res = TEE_AllocateOperation(&op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
	if (res != TEE_SUCCESS) {
		EMSG("cal_sha256: TEE_AllocateOperation(SHA256) failed: 0x%08x", res);
		TEE_Free(hash_buffer);
		return NULL;
	}

	// 计算SHA256哈希值
	res = TEE_DigestDoFinal(op, string, strlen(string), hash_buffer, &hash_size);
	if (res != TEE_SUCCESS) {
		EMSG("cal_sha256: TEE_DigestDoFinal(SHA256) failed: 0x%08x", res);
		TEE_FreeOperation(op);
		TEE_Free(hash_buffer);
		return NULL;
	}

	// EMSG("cal_sha256: SHA256 hash computed successfully, size: %" PRIu32 " bytes", hash_size);


	// 清理操作句柄
	TEE_FreeOperation(op);

	// 返回二进制哈希值（调用者需要负责释放内存）
	return hash_buffer;
}

// 新增安全存储创建函数，输入(index字符串, string)
static TEE_Result create_secure_storage(const char *index, const char *string)
{
	TEE_ObjectHandle object;
	TEE_Result res;
	char obj_id[64];  // 对象ID缓冲区，增大以容纳字符串index
	size_t obj_id_sz;
	char *data;
	size_t data_sz;
	uint32_t obj_data_flag;

	
	// 检查输入参数
	if (!index || !string) {
		EMSG("create_secure_storage: Invalid index or string parameter");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	// 构造对象ID：直接使用index字符串作为标识
	snprintf(obj_id, sizeof(obj_id), "secure_obj_%s", index);
	obj_id_sz = strlen(obj_id);

	// 获取字符串数据
	data_sz = strlen(string);
	data = TEE_Malloc(data_sz, 0);
	if (!data) {
		EMSG("create_secure_storage: Failed to allocate memory for data");
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	// 复制字符串数据
	TEE_MemMove(data, string, data_sz);

	// 设置对象数据标志
	obj_data_flag = TEE_DATA_FLAG_ACCESS_READ |		/* 可以读取对象 */
			TEE_DATA_FLAG_ACCESS_WRITE |		/* 可以写入对象 */
			TEE_DATA_FLAG_ACCESS_WRITE_META |	/* 可以销毁或重命名对象 */
			TEE_DATA_FLAG_OVERWRITE;		/* 覆盖同ID的现有对象 */

	// 在安全存储中创建持久对象
	res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					obj_data_flag,
					TEE_HANDLE_NULL,
					NULL, 0,		/* 不立即填充数据 */
					&object);
	if (res != TEE_SUCCESS) {
		EMSG("create_secure_storage: TEE_CreatePersistentObject failed 0x%08x", res);
		TEE_Free(data);
		return res;
	}

	// 将字符串数据写入对象
	res = TEE_WriteObjectData(object, data, data_sz);
	if (res != TEE_SUCCESS) {
		EMSG("create_secure_storage: TEE_WriteObjectData failed 0x%08x", res);
		TEE_CloseAndDeletePersistentObject1(object);
		TEE_Free(data);
		return res;
	}

	// 成功创建，关闭对象
	TEE_CloseObject(object);
	TEE_Free(data);

	EMSG("create_secure_storage: Successfully created secure storage object '%s' with index '%s'", obj_id, index);
	EMSG("create_secure_storage: Stored string: '%s' (length: %zu)", string, data_sz);

	return TEE_SUCCESS;
}

// 新增安全存储读取函数，输入(index字符串)，返回对应索引的安全存储内容
static char* read_secure_storage(const char *index)
{
	TEE_ObjectHandle object;
	TEE_ObjectInfo object_info;
	TEE_Result res;
	uint32_t read_bytes;
	char obj_id[64];  // 对象ID缓冲区，增大以容纳字符串index
	size_t obj_id_sz;
	char *data;
	size_t data_sz;
	char *output_string;

	// 检查输入参数
	if (!index) {
		EMSG("read_secure_storage: Invalid index parameter");
		return NULL;
	}

	// 构造对象ID：直接使用index字符串作为标识
	snprintf(obj_id, sizeof(obj_id), "secure_obj_%s", index);
	obj_id_sz = strlen(obj_id);

	// EMSG("read_secure_storage: Attempting to read object '%s' with index '%s'", obj_id, index);

	// 打开持久对象
	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					TEE_DATA_FLAG_ACCESS_READ |
					TEE_DATA_FLAG_SHARE_READ,
					&object);
	if (res != TEE_SUCCESS) {
		EMSG("read_secure_storage: Failed to open persistent object '%s', res=0x%08x", obj_id, res);
		return NULL;
	}

	// 获取对象信息
	res = TEE_GetObjectInfo1(object, &object_info);
	if (res != TEE_SUCCESS) {
		EMSG("read_secure_storage: Failed to get object info for '%s', res=0x%08x", obj_id, res);
		TEE_CloseObject(object);
		return NULL;
	}

	// EMSG("read_secure_storage: Object '%s' found, data size: %u bytes", obj_id, object_info.dataSize);

	// 分配数据缓冲区
	data_sz = object_info.dataSize;
	data = TEE_Malloc(data_sz, 0);
	if (!data) {
		EMSG("read_secure_storage: Failed to allocate memory for data (size: %zu)", data_sz);
		TEE_CloseObject(object);
		return NULL;
	}

	// 读取对象数据
	res = TEE_ReadObjectData(object, data, object_info.dataSize, &read_bytes);
	if (res != TEE_SUCCESS) {
		EMSG("read_secure_storage: TEE_ReadObjectData failed 0x%08x, read %" PRIu32 " over %u",
				res, read_bytes, object_info.dataSize);
		TEE_Free(data);
		TEE_CloseObject(object);
		return NULL;
	}

	if (read_bytes != object_info.dataSize) {
		EMSG("read_secure_storage: Incomplete read: got %" PRIu32 " bytes, expected %u bytes",
				read_bytes, object_info.dataSize);
		TEE_Free(data);
		TEE_CloseObject(object);
		return NULL;
	}

	// 分配输出字符串缓冲区（包含null终止符）
	output_string = TEE_Malloc(data_sz + 1, 0);
	if (!output_string) {
		EMSG("read_secure_storage: Failed to allocate output string buffer");
		TEE_Free(data);
		TEE_CloseObject(object);
		return NULL;
	}

	// 复制数据到输出缓冲区并添加null终止符
	TEE_MemMove(output_string, data, data_sz);
	output_string[data_sz] = '\0';

	// EMSG("read_secure_storage: Successfully read %zu bytes from object '%s'", data_sz, obj_id);
	// EMSG("read_secure_storage: Content: '%s'", output_string);

	// 清理临时资源
	TEE_Free(data);
	TEE_CloseObject(object);

	// 返回读取到的字符串内容
	return output_string;
}

// 新增安全存储删除函数，输入(index字符串)，删除对应索引的安全存储对象
static TEE_Result delete_secure_storage(const char *index)
{
	TEE_ObjectHandle object;
	TEE_Result res;
	char obj_id[64];  // 对象ID缓冲区，增大以容纳字符串index
	size_t obj_id_sz;

	// 检查输入参数
	if (!index) {
		EMSG("delete_secure_storage: Invalid index parameter");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	// 构造对象ID：直接使用index字符串作为标识
	snprintf(obj_id, sizeof(obj_id), "secure_obj_%s", index);
	obj_id_sz = strlen(obj_id);

	EMSG("delete_secure_storage: Attempting to delete object '%s' with index '%s'", obj_id, index);

	// 检查对象是否存在并删除它
	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					TEE_DATA_FLAG_ACCESS_READ |
					TEE_DATA_FLAG_ACCESS_WRITE_META, /* 必须允许删除 */
					&object);
	if (res != TEE_SUCCESS) {
		EMSG("delete_secure_storage: Failed to open persistent object '%s', res=0x%08x", obj_id, res);
		return res;
	}

	// 关闭并删除持久对象
	TEE_CloseAndDeletePersistentObject1(object);

	EMSG("delete_secure_storage: Successfully deleted object '%s' with index '%s'", obj_id, index);

	return TEE_SUCCESS;
}

// 新增安全存储追加函数，输入(index字符串, string)，在指定索引的安全存储中追加字符串
static TEE_Result append_secure_storage(const char *index, const char *string)
{
	TEE_ObjectHandle object;
	TEE_ObjectInfo object_info;
	TEE_Result res;
	uint32_t read_bytes;
	char obj_id[64];  // 对象ID缓冲区
	size_t obj_id_sz;
	char *existing_data = NULL;
	char *new_data = NULL;
	size_t existing_size = 0;
	size_t new_size = 0;
	size_t total_size = 0;
	uint32_t obj_data_flag;

	// 检查输入参数
	if (!index || !string) {
		EMSG("append_secure_storage: Invalid index or string parameter");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	// 构造对象ID：直接使用index字符串作为标识
	snprintf(obj_id, sizeof(obj_id), "secure_obj_%s", index);
	obj_id_sz = strlen(obj_id);

	EMSG("append_secure_storage: Attempting to append to object '%s' with index '%s'", obj_id, index);
	EMSG("append_secure_storage: String to append: '%s' (length: %zu)", string, strlen(string));

	// 第一步：尝试打开现有的持久对象
	res = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE,
					obj_id, obj_id_sz,
					TEE_DATA_FLAG_ACCESS_READ |
					TEE_DATA_FLAG_ACCESS_WRITE |
					TEE_DATA_FLAG_ACCESS_WRITE_META,
					&object);
	if (res != TEE_SUCCESS) {
		// 如果对象不存在，则创建一个新对象
		EMSG("append_secure_storage: Object '%s' does not exist, creating new object", obj_id);
		
		// 设置对象数据标志
		obj_data_flag = TEE_DATA_FLAG_ACCESS_READ |		/* 可以读取对象 */
				TEE_DATA_FLAG_ACCESS_WRITE |		/* 可以写入对象 */
				TEE_DATA_FLAG_ACCESS_WRITE_META |	/* 可以销毁或重命名对象 */
				TEE_DATA_FLAG_OVERWRITE;		/* 覆盖同ID的现有对象 */

		// 创建新的持久对象
		res = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE,
						obj_id, obj_id_sz,
						obj_data_flag,
						TEE_HANDLE_NULL,
						NULL, 0,		/* 不立即填充数据 */
						&object);
		if (res != TEE_SUCCESS) {
			EMSG("append_secure_storage: TEE_CreatePersistentObject failed 0x%08x", res);
			return res;
		}

		// 直接写入新字符串
		res = TEE_WriteObjectData(object, string, strlen(string));
		if (res != TEE_SUCCESS) {
			EMSG("append_secure_storage: TEE_WriteObjectData failed 0x%08x", res);
			TEE_CloseAndDeletePersistentObject1(object);
			return res;
		}

		// 成功创建并写入，关闭对象
		TEE_CloseObject(object);
		EMSG("append_secure_storage: Successfully created new object '%s' with content: '%s'", obj_id, string);
		return TEE_SUCCESS;
	}

	// 第二步：对象存在，读取现有数据
	EMSG("append_secure_storage: Object '%s' exists, reading existing data", obj_id);

	// 获取对象信息
	res = TEE_GetObjectInfo1(object, &object_info);
	if (res != TEE_SUCCESS) {
		EMSG("append_secure_storage: Failed to get object info for '%s', res=0x%08x", obj_id, res);
		TEE_CloseObject(object);
		return res;
	}

	existing_size = object_info.dataSize;
	EMSG("append_secure_storage: Existing data size: %zu bytes", existing_size);

	// 分配现有数据缓冲区
	existing_data = TEE_Malloc(existing_size, 0);
	if (!existing_data) {
		EMSG("append_secure_storage: Failed to allocate memory for existing data (size: %zu)", existing_size);
		TEE_CloseObject(object);
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	// 读取现有数据
	res = TEE_ReadObjectData(object, existing_data, existing_size, &read_bytes);
	if (res != TEE_SUCCESS) {
		EMSG("append_secure_storage: TEE_ReadObjectData failed 0x%08x, read %" PRIu32 " over %zu",
				res, read_bytes, existing_size);
		TEE_Free(existing_data);
		TEE_CloseObject(object);
		return res;
	}

	if (read_bytes != existing_size) {
		EMSG("append_secure_storage: Incomplete read: got %" PRIu32 " bytes, expected %zu bytes",
				read_bytes, existing_size);
		TEE_Free(existing_data);
		TEE_CloseObject(object);
		return TEE_ERROR_GENERIC;
	}

	// 第三步：准备新的合并数据
	new_size = strlen(string);
	// 如果需要添加分隔符，计算总大小时要包含分隔符的长度
	total_size = existing_size + new_size + 1; // +1 for separator if needed

	// 分配新数据缓冲区
	new_data = TEE_Malloc(total_size, 0);
	if (!new_data) {
		EMSG("append_secure_storage: Failed to allocate memory for new data (size: %zu)", total_size);
		TEE_Free(existing_data);
		TEE_CloseObject(object);
		return TEE_ERROR_OUT_OF_MEMORY;
	}

	// 复制现有数据到新缓冲区
	TEE_MemMove(new_data, existing_data, existing_size);
	// 如果需要分隔符，添加它
	new_data[existing_size] = ','; // 添加逗号分隔符
	// 追加新字符串到新缓冲区
	TEE_MemMove(new_data + existing_size + 1, string, new_size);

	EMSG("append_secure_storage: Combined data size: %zu bytes", total_size);
	EMSG("append_secure_storage: Existing content: '%.*s'", (int)existing_size, existing_data);
	EMSG("append_secure_storage: Appended content: '%s'", string);

	// 第四步：将合并后的数据写回对象
	// 首先清空对象数据
	res = TEE_SeekObjectData(object, 0, TEE_DATA_SEEK_SET);
	if (res != TEE_SUCCESS) {
		EMSG("append_secure_storage: TEE_SeekObjectData failed 0x%08x", res);
		TEE_Free(existing_data);
		TEE_Free(new_data);
		TEE_CloseObject(object);
		return res;
	}

	// 写入合并后的数据
	res = TEE_WriteObjectData(object, new_data, total_size);
	if (res != TEE_SUCCESS) {
		EMSG("append_secure_storage: TEE_WriteObjectData failed 0x%08x", res);
		TEE_Free(existing_data);
		TEE_Free(new_data);
		TEE_CloseObject(object);
		return res;
	}

	// 成功完成追加操作
	TEE_CloseObject(object);
	TEE_Free(existing_data);
	TEE_Free(new_data);

	EMSG("append_secure_storage: Successfully appended to object '%s' with index '%s'", obj_id, index);
	EMSG("append_secure_storage: Final data size: %zu bytes", total_size);

	return TEE_SUCCESS;
}

// 在cal_sha256函数后添加一个辅助函数，将二进制哈希值转换为十六进制字符串
static char* hash_to_hex_string(const uint8_t *hash, size_t hash_len)
{
    char *hex_string;  // 将变量声明移到函数开头
    
    if (!hash || hash_len == 0) {
        return NULL;
    }
    
    // 分配字符串缓冲区（每个字节需要2个十六进制字符 + null终止符）
    hex_string = TEE_Malloc(hash_len * 2 + 1, 0);
    if (!hex_string) {
        EMSG("hash_to_hex_string: Failed to allocate memory for hex string");
        return NULL;
    }
    
    // 将二进制数据转换为十六进制字符串
    for (size_t i = 0; i < hash_len; i++) {
        snprintf(hex_string + (i * 2), 3, "%02x", hash[i]);
    }
    hex_string[hash_len * 2] = '\0';  // 确保null终止
    
    return hex_string;
}

// 修改后的主函数，清理未使用的变量并实际使用函数
static TEE_Result test_ta_fun(uint32_t param_types, TEE_Param params[TEE_NUM_PARAMS])
{
	const uint32_t exp_param_types =
		TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,  // 改为VALUE_INPUT
				TEE_PARAM_TYPE_MEMREF_OUTPUT,
				TEE_PARAM_TYPE_NONE,
				TEE_PARAM_TYPE_NONE);
	uint32_t input_size;
	uint8_t *output_buffer;
	uint32_t output_size;
	char *time_string;
	uint32_t random_num;
	
	// 检查参数类型
	if (param_types != exp_param_types)
		return TEE_ERROR_BAD_PARAMETERS;
	
	// 获取输入参数
	input_size = params[0].value.a;           // 需要的随机数大小
	output_buffer = params[1].memref.buffer;  // 输出缓冲区
	output_size = params[1].memref.size;      // 输出缓冲区大小

	EMSG("test_ta_fun: ===== Function Start =====");
	EMSG("test_ta_fun: Requested random size: %" PRIu32 " bytes", input_size);
	EMSG("test_ta_fun: Output buffer size: %" PRIu32 " bytes", output_size);
	
	// 第一步：获取并显示系统当前时间
	time_string = get_ree_system_time_string();
	EMSG("test_ta_fun: ===== System Current Time =====");
	EMSG("test_ta_fun: %s", time_string);

	// 第二步：生成4字节随机数
	random_num = generate_random_4byte_integer();
	EMSG("test_ta_fun: ===== Random Data Generation =====");
	EMSG("test_ta_fun: Generated 4-byte random integer: 0x%08x (%" PRIu32 ")", random_num, random_num);


	//读取并输出12345-managers安全存储的内容
	EMSG("test_ta_fun: ===== Reading 12345-managers Storage Content =====");
		
	const char *read_index = "12345-managers";
	EMSG("test_ta_fun: Attempting to read secure storage with index: '%s'", read_index);

	char *storage_content = read_secure_storage(read_index);
	EMSG("test_ta_fun: Storage content: %s", storage_content);

	EMSG("test_ta_fun: ===== Testing get_tee_pubkey() Function =====");
	
	// // 先尝试删除现有的持久化密钥
	// const char *key_uuid_to_delete = "trust_git_key#0";
	// EMSG("test_ta_fun: Deleting existing persistent key with UUID: '%s'", key_uuid_to_delete);
	
	// // 尝试打开持久化对象，如果成功则删除它
	// TEE_ObjectHandle temp_obj = TEE_HANDLE_NULL;
	// TEE_Result delete_result = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, 
	//                                                     key_uuid_to_delete, 
	//                                                     strlen(key_uuid_to_delete) + 1,  // 包含null终止符
	//                                                     TEE_DATA_FLAG_ACCESS_READ,      // 只使用读权限
	//                                                     &temp_obj);
	// if (delete_result == TEE_SUCCESS) {
	// 	// 如果对象存在，删除它
	// 	TEE_CloseAndDeletePersistentObject(temp_obj);
	// 	EMSG("test_ta_fun: ✓ Successfully deleted existing persistent key");
	// } else if (delete_result == TEE_ERROR_ITEM_NOT_FOUND) {
	// 	EMSG("test_ta_fun: ℹ Persistent key not found (already deleted or never existed)");
	// } else {
	// 	EMSG("test_ta_fun: ✗ Failed to check persistent key: 0x%08x", delete_result);
	// }
	
	// 测试get_tee_pubkey函数
	const char *test_key_uuid = "trust_git_key#0";
	uint8_t *modulus = NULL;
	size_t modulus_len = 0;
	uint8_t *exponent = NULL;
	size_t exponent_len = 0;
	
	EMSG("test_ta_fun: Testing get_tee_pubkey with UUID: '%s'", test_key_uuid);
	
	TEE_Result pubkey_result = get_tee_pubkey(test_key_uuid, &modulus, &modulus_len, 
	                                         &exponent, &exponent_len);
	if (pubkey_result == TEE_SUCCESS) {
		EMSG("test_ta_fun: ✓ get_tee_pubkey() test successful!");
		EMSG("test_ta_fun: Modulus length: %zu bytes", modulus_len);
		EMSG("test_ta_fun: Exponent length: %zu bytes", exponent_len);
		
		// 直接输出完整的modulus
		EMSG("test_ta_fun: Modulus: ");
		for (size_t i = 0; i < modulus_len; i++) {
			EMSG("%02x", modulus[i]);
		}
		EMSG("");
		
		// 直接输出完整的exponent
		EMSG("test_ta_fun: Exponent: ");
		for (size_t i = 0; i < exponent_len; i++) {
			EMSG("%02x", exponent[i]);
		}
		EMSG("");
		
		// 清理分配的内存
		if (modulus) {
			TEE_Free(modulus);
			modulus = NULL;
		}
		if (exponent) {
			TEE_Free(exponent);
			exponent = NULL;
		}
		
		EMSG("test_ta_fun: ✓ Memory cleaned up successfully");
	} else {
		EMSG("test_ta_fun: ✗ get_tee_pubkey() test failed: 0x%08x", pubkey_result);
		
		// 清理可能已分配的内存
		if (modulus) {
			TEE_Free(modulus);
			modulus = NULL;
		}
		if (exponent) {
			TEE_Free(exponent);
			exponent = NULL;
		}
	}

	EMSG("test_ta_fun: ===== get_tee_pubkey() Test Complete =====");
	// 第五步：检查输出缓冲区大小（需要4字节来存储随机数）
	if (output_size < 4) {
		EMSG("test_ta_fun: Output buffer too small, need 4 bytes, got %" PRIu32, output_size);
		params[1].memref.size = 4;
		return TEE_ERROR_SHORT_BUFFER;
	}
	
	// 第六步：将4字节随机数返回给CA
	TEE_MemMove(output_buffer, &random_num, 4);
	params[1].memref.size = 4;
	
	EMSG("test_ta_fun: ===== Function Complete =====");
	EMSG("test_ta_fun: Successfully returned 4-byte random number to CA: 0x%08x", random_num);


	return TEE_SUCCESS;	
}

// 在verify_contribute_data函数后添加show_contribute_block函数
static void show_contribute_block(const struct contribute_block *block)
{
    if (!block) {
        EMSG("show_contribute_block: Invalid block parameter");
        return;
    }
    
    EMSG("===== Contribute Block Details =====");
    
    // 1. 显示parent_hash (32字节)
    EMSG("Parent Hash (32 bytes):");
    for (int i = 0; i < 32; i++) {
        if (i % 16 == 0) {
            EMSG("  [%02d-%02d]: ", i, i + 15);
        }
        EMSG("%02x", block->parent_hash[i]);
        if (i % 16 == 15) {
            EMSG("");  // 换行
        } else if (i % 4 == 3) {
            EMSG(" ");  // 每4个字节加一个空格
        }
    }
    if (31 % 16 != 15) {
        EMSG("");  // 最后一行换行
    }
    
    // 2. 显示op字符串
    EMSG("Operation: '%s' (length: %zu)", block->op, strlen(block->op));
    
    // 3. 显示op_key (512字节) - 作为字符串显示
    EMSG("Operation Key (PKCS#8 format):");
    EMSG("  Length: %zu bytes", strlen((char*)block->op_key));
    EMSG("  Content: '%s'", (char*)block->op_key);
    
    // 4. 显示contribute_hash (32字节)
    EMSG("Contribute Hash (32 bytes):");
    for (int i = 0; i < 32; i++) {
        if (i % 16 == 0) {
            EMSG("  [%02d-%02d]: ", i, i + 15);
        }
        EMSG("%02x", block->contribute_hash[i]);
        if (i % 16 == 15) {
            EMSG("");  // 换行
        } else if (i % 4 == 3) {
            EMSG(" ");  // 每4个字节加一个空格
        }
    }
    if (31 % 16 != 15) {
        EMSG("");  // 最后一行换行
    }
    
    // 5. 显示tee_timestamp
    EMSG("TEE Timestamp: '%s' (length: %zu)", block->tee_timestamp, strlen((char*)block->tee_timestamp));
    
    // 6. 显示tee_signature (256字节) - 只显示前64字节
    EMSG("TEE Signature (256 bytes, showing first 64 bytes):");
    for (int i = 0; i < 64 && i < 256; i++) {
        if (i % 16 == 0) {
            EMSG("  [%02d-%02d]: ", i, i + 15);
        }
        EMSG("%02x", block->tee_signature[i]);
        if (i % 16 == 15) {
            EMSG("");  // 换行
        } else if (i % 4 == 3) {
            EMSG(" ");  // 每4个字节加一个空格
        }
    }
    if (63 % 16 != 15) {
        EMSG("");  // 最后一行换行
    }
    EMSG("  ... (remaining %d bytes not shown)", 256 - 64);
    
    // 7. 显示结构体总大小
    EMSG("Total Block Size: %zu bytes", sizeof(struct contribute_block));
    EMSG("  - parent_hash: %zu bytes", sizeof(block->parent_hash));
    EMSG("  - op: %zu bytes", sizeof(block->op));
    EMSG("  - op_key: %zu bytes", sizeof(block->op_key));
    EMSG("  - contribute_hash: %zu bytes", sizeof(block->contribute_hash));
    EMSG("  - tee_timestamp: %zu bytes", sizeof(block->tee_timestamp));
    EMSG("  - tee_signature: %zu bytes", sizeof(block->tee_signature));
    
    EMSG("===== End of Contribute Block Details =====");
}


// 新增权限验证函数，输入(op_key, RepID)，返回权限验证结果
static TEE_Result verify_permission(const char *op_key, uint32_t RepID)
{
	TEE_Result result = TEE_SUCCESS;
	uint8_t *op_key_hash = NULL;
	char managers_index[128];
	char founders_index[128];
	char *managers_content = NULL;
	char *founders_content = NULL;
	bool is_manager = false;
	bool is_founder = false;
	char op_key_hash_hex[65];

	// 检查输入参数
	if (!op_key) {
		EMSG("verify_permission: Invalid op_key parameter");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	// EMSG("verify_permission: ===== Starting Permission Verification =====");
	// EMSG("verify_permission: RepID: %u", RepID);
	// EMSG("verify_permission: op_key: %s", op_key);

	// 1. 计算op_key的SHA256哈希值
	op_key_hash = cal_sha256(op_key);
	if (op_key_hash == NULL) {
		EMSG("verify_permission: ✗ Failed to calculate op_key hash");
		return TEE_ERROR_GENERIC;
	}

	// 将二进制哈希值转换为十六进制字符串用于显示和比较
	for (int i = 0; i < 32; i++) {
		snprintf(op_key_hash_hex + (i * 2), 3, "%02x", op_key_hash[i]);
	}
	op_key_hash_hex[64] = '\0';

	// EMSG("verify_permission: ✓ op_key hash calculated successfully: %s", op_key_hash_hex);

	// 2. 构造安全存储索引
	snprintf(managers_index, sizeof(managers_index), "%u-managers", RepID);
	snprintf(founders_index, sizeof(founders_index), "%u-founders", RepID);

	// EMSG("verify_permission: Reading secure storage for managers index: '%s'", managers_index);
	// EMSG("verify_permission: Reading secure storage for founders index: '%s'", founders_index);

	// 3. 读取managers安全存储内容
	managers_content = read_secure_storage(managers_index);
	if (managers_content != NULL) {
		// 添加安全检查
		size_t content_len = strlen(managers_content);
		// EMSG("verify_permission: ✓ Successfully read managers content: '%s'", managers_content);
		// EMSG("verify_permission: Content length: %zu", content_len);
		
		// 验证字符串是否有效
		if (content_len > 0 && content_len < 10000) { // 合理的长度检查
			// 检查op_key_hash是否在managers内容中
			if (strstr(managers_content, op_key_hash_hex) != NULL) {
				// EMSG("verify_permission: ✓ op_key_hash found in managers secure storage");
				// EMSG("verify_permission: ✓ Authorization verified: op_key is authorized as manager");
				is_manager = true;
			} else {
				EMSG("verify_permission: ✗ op_key_hash NOT found in managers secure storage");
			}
		} else {
			EMSG("verify_permission: ✗ Invalid managers content length: %zu", content_len);
		}

		TEE_Free(managers_content);
		managers_content = NULL;
	} else {
		EMSG("verify_permission: ✗ Failed to read managers secure storage or storage does not exist");
	}

	// 4. 读取founders安全存储内容
	founders_content = read_secure_storage(founders_index);
	if (founders_content != NULL) {
		// 添加安全检查
		size_t content_len = strlen(founders_content);
		// EMSG("verify_permission: ✓ Successfully read founders content: '%s'", founders_content);
		// EMSG("verify_permission: Content length: %zu", content_len);
		
		// 验证字符串是否有效
		if (content_len > 0 && content_len < 10000) { // 合理的长度检查
			// 检查op_key_hash是否在founders内容中
			if (strstr(founders_content, op_key_hash_hex) != NULL) {
				// EMSG("verify_permission: ✓ op_key_hash found in founders secure storage");
				// EMSG("verify_permission: ✓ Authorization verified: op_key is authorized as founder");
				is_founder = true;
			} else {
				EMSG("verify_permission: ✗ op_key_hash NOT found in founders secure storage");
			}
		} else {
			EMSG("verify_permission: ✗ Invalid founders content length: %zu", content_len);
		}

		TEE_Free(founders_content);
		founders_content = NULL;
	} else {
		EMSG("verify_permission: ✗ Failed to read founders secure storage or storage does not exist");
	}

	// 5. 综合判断op_key的授权状态
	// EMSG("verify_permission: ===== Authorization Summary =====");

	// 输出最终授权结果
	if (is_founder) {
		// EMSG("verify_permission: ✓ FINAL RESULT: op_key is authorized as FOUNDER (highest privilege)");
		result = TEE_SUCCESS; // 成功，具有founder权限
	} else if (is_manager) {
		// EMSG("verify_permission: ✓ FINAL RESULT: op_key is authorized as MANAGER");
		result = TEE_SUCCESS; // 成功，具有manager权限
	} else {
		// EMSG("verify_permission: ✗ FINAL RESULT: op_key is NOT authorized (not found in managers or founders)");
		result = TEE_ERROR_ACCESS_DENIED; // 拒绝访问，无权限
	}

	// 6. 清理资源
	if (op_key_hash != NULL) {
		TEE_Free(op_key_hash);
		op_key_hash = NULL;
	}

	// EMSG("verify_permission: ===== Permission Verification Complete =====");
	// EMSG("verify_permission: Result: %s", (result == TEE_SUCCESS) ? "SUCCESS" : "ACCESS_DENIED");

	return result;
}


// 添加辅助函数
static uint8_t hex_char_to_byte(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
}

// 新增生成贡献区块函数，输入(RepID, op, op_key, contribute_hash)，返回contribute_block结构体
static TEE_Result gen_contribute_block(uint32_t RepID, const char *op, const unsigned char *op_key, 
                                       const unsigned char *contribute_hash, struct contribute_block *block)
{
	TEE_Result result = TEE_SUCCESS;
	char parent_hash_index[128];
	char *parent_hash_content = NULL;
	char *time_string = NULL;
	uint8_t *data_to_sign = NULL;
	size_t data_to_sign_len;
	uint32_t signature_len = 256; // RSA 2048签名长度
	size_t offset = 0; // 移到函数开头

	// 检查输入参数
	if (!op || !op_key || !contribute_hash || !block) {
		EMSG("gen_contribute_block: Invalid input parameters");
		return TEE_ERROR_BAD_PARAMETERS;
	}

	// EMSG("gen_contribute_block: ===== Starting Contribute Block Generation =====");
	// EMSG("gen_contribute_block: RepID: %u", RepID);
	// EMSG("gen_contribute_block: op: %s", op);

	// 1. 构造安全存储索引并读取parent_hash
	snprintf(parent_hash_index, sizeof(parent_hash_index), "%u-parenthash", RepID);
	// EMSG("gen_contribute_block: Reading parent hash from index: '%s'", parent_hash_index);

	parent_hash_content = read_secure_storage(parent_hash_index);
	if (parent_hash_content == NULL) {
		EMSG("gen_contribute_block: ✗ Failed to read parent hash from secure storage");
		result = TEE_ERROR_ITEM_NOT_FOUND;
		goto cleanup;
	}

	// 解析十六进制字符串为二进制数据
	for (int i = 0; i < 32; i++) {
		char hex_pair[3] = {0};
		hex_pair[0] = parent_hash_content[i * 2];
		hex_pair[1] = parent_hash_content[i * 2 + 1];
		
		// 手动转换十六进制
		block->parent_hash[i] = (hex_char_to_byte(hex_pair[0]) << 4) | 
							   hex_char_to_byte(hex_pair[1]);
	}

	// EMSG("gen_contribute_block: ✓ Successfully read parent hash");

	// 2. 获取当前时间戳
	time_string = get_ree_system_time_string();
	if (time_string == NULL) {
		EMSG("gen_contribute_block: ✗ Failed to get system time");
		result = TEE_ERROR_GENERIC;
		goto cleanup;
	}

	// 将时间戳字符串复制到结构体中
	strncpy((char*)block->tee_timestamp, time_string, sizeof(block->tee_timestamp) - 1);
	block->tee_timestamp[sizeof(block->tee_timestamp) - 1] = '\0';

	// EMSG("gen_contribute_block: ✓ Successfully got timestamp: %s", time_string);

	// 3. 复制其他字段
	strncpy(block->op, op, sizeof(block->op) - 1);
	block->op[sizeof(block->op) - 1] = '\0';
	memcpy(block->op_key, op_key, sizeof(block->op_key));
	memcpy(block->contribute_hash, contribute_hash, sizeof(block->contribute_hash));

	// 4. 准备待签名数据：parent_hash + op + op_key + contribute_hash + tee_timestamp
	size_t op_key_len = strlen((char*)op_key);  // 计算op_key的实际长度
	data_to_sign_len = 32 + strlen(op) + op_key_len + 32 + strlen(time_string);
	data_to_sign = TEE_Malloc(data_to_sign_len, 0);
	if (data_to_sign == NULL) {
		EMSG("gen_contribute_block: ✗ Failed to allocate memory for data to sign");
		result = TEE_ERROR_OUT_OF_MEMORY;
		goto cleanup;
	}

	offset = 0;
	memcpy(data_to_sign + offset, block->parent_hash, 32);
	offset += 32;
	memcpy(data_to_sign + offset, op, strlen(op));
	offset += strlen(op);
	memcpy(data_to_sign + offset, op_key, op_key_len);  // 使用实际长度
	offset += op_key_len;  // 使用实际长度
	memcpy(data_to_sign + offset, contribute_hash, 32);
	offset += 32;
	memcpy(data_to_sign + offset, time_string, strlen(time_string));

	// EMSG("gen_contribute_block: ✓ Data prepared for signing, length: %zu", data_to_sign_len);

	// 5. 使用封装的TEE签名函数
	// EMSG("gen_contribute_block: Generating TEE signature");
	result = gen_tee_sig(data_to_sign, data_to_sign_len, block->tee_signature, &signature_len);
	if (result != TEE_SUCCESS) {
		EMSG("gen_contribute_block: ✗ Failed to generate TEE signature: 0x%08x", result);
		goto cleanup;
	}

	// EMSG("gen_contribute_block: ✓ Successfully generated signature, length: %u", signature_len);
	// EMSG("gen_contribute_block: ===== Contribute Block Generation Complete =====");

cleanup:
	// 清理资源
	if (parent_hash_content != NULL) {
		TEE_Free(parent_hash_content);
		parent_hash_content = NULL;
	}
	if (time_string != NULL) {
		TEE_Free(time_string);
		time_string = NULL;
	}
	if (data_to_sign != NULL) {
		TEE_Free(data_to_sign);
		data_to_sign = NULL;
	}
	return result;
}


static TEE_Result verify_contribute_data(const struct contribute_data *data, struct contribute_block *output_block)
{
    // Declare all variables at the beginning of function
    TEE_ObjectHandle public_key_obj;
    TEE_OperationHandle verify_op;
    TEE_OperationHandle hash_op;
    TEE_Result result;
    TEE_ObjectInfo obj_info;

	// TEE_Time __verify_start_time;
    // TEE_Time __verify_end_time;
    // uint64_t __verify_start_ms;
    // uint64_t __verify_end_ms;
    // uint64_t __verify_elapsed_ms;

    uint8_t *data_to_verify_ptr;  // 改为指针
    size_t data_to_verify_len;
    uint8_t data_hash[32];
    uint32_t hash_len;
    size_t actual_op_key_len;
    
    // Initialize objects
    public_key_obj = TEE_HANDLE_NULL;
    verify_op = TEE_HANDLE_NULL;
    hash_op = TEE_HANDLE_NULL;
    data_to_verify_ptr = NULL;
    
    // 检查输出参数
    if (!output_block) {
        EMSG("verify_contribute_data: Invalid output_block parameter");
        return TEE_ERROR_BAD_PARAMETERS;
    }
    
    // EMSG("=== verify_contribute_data entered ===");
    
    // 使用动态分配而不是栈数组
    data_to_verify_ptr = TEE_Malloc(4096, 0);
    if (!data_to_verify_ptr) {
        EMSG("✗ Failed to allocate data_to_verify buffer");
        result = TEE_ERROR_OUT_OF_MEMORY;
        goto cleanup;
    }
    
    // EMSG("✓ Buffer allocated successfully");
    
    // 1. 基本验证
    if (data->RepID == 0 || strlen(data->op) == 0) {
        EMSG("✗ Basic validation failed");
        result = TEE_ERROR_BAD_PARAMETERS;
        goto cleanup;
    }
    // EMSG("✓ Basic validation passed");
    

    // 2. 准备验证数据
    data_to_verify_len = 0;
    // EMSG("Preparing data for verification...");
    
    // 复制 RepID
    TEE_MemMove(data_to_verify_ptr + data_to_verify_len, &data->RepID, sizeof(data->RepID));
    data_to_verify_len += sizeof(data->RepID);
    // EMSG("RepID copied, length now: %zu", data_to_verify_len);
    
    // 复制 op
    TEE_MemMove(data_to_verify_ptr + data_to_verify_len, data->op, strlen(data->op));
    data_to_verify_len += strlen(data->op);
    // EMSG("Op copied, length now: %zu", data_to_verify_len);

    // 复制 op_key - 修复：只复制实际内容长度
    actual_op_key_len = strlen((char*)data->op_key);
    // EMSG("Op_key actual content length: %zu bytes (field size: %zu bytes)", actual_op_key_len, sizeof(data->op_key));
    
    TEE_MemMove(data_to_verify_ptr + data_to_verify_len, data->op_key, actual_op_key_len);
    data_to_verify_len += actual_op_key_len;
    // EMSG("Op_key copied, length now: %zu", data_to_verify_len);
    
    // 复制 contribute_hash
    TEE_MemMove(data_to_verify_ptr + data_to_verify_len, data->contribute_hash, sizeof(data->contribute_hash));
    data_to_verify_len += sizeof(data->contribute_hash);
    // EMSG("Hash copied, length now: %zu", data_to_verify_len);
    
    // EMSG("✓ Data preparation completed: %zu bytes", data_to_verify_len);
    
    // 3. 计算哈希值
    // EMSG("Allocating hash operation...");
    result = TEE_AllocateOperation(&hash_op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to allocate hash operation: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("✓ Hash operation allocated");
    
    hash_len = sizeof(data_hash);
    // EMSG("Computing hash...");
    result = TEE_DigestDoFinal(hash_op, data_to_verify_ptr, data_to_verify_len, data_hash, &hash_len);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to compute hash: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("✓ Hash computed successfully: %u bytes", hash_len);
    
    // 4. 导入PKCS#8公钥
    // EMSG("Importing PKCS#8 public key...");
    result = import_pkcs8_rsa_public_key((char*)data->op_key, &public_key_obj);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to import public key: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("✓ Public key imported successfully");
    
    // 5. 创建验证操作
    // EMSG("Allocating verify operation...");
    result = TEE_AllocateOperation(&verify_op, TEE_ALG_RSASSA_PKCS1_V1_5_SHA256, TEE_MODE_VERIFY, 2048);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to allocate verify operation: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("✓ Verify operation allocated");
    
    // 6. 设置公钥
    // EMSG("Setting operation key...");
    result = TEE_SetOperationKey(verify_op, public_key_obj);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to set operation key: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("✓ Operation key set");
    
    // 显示签名字段大小
    // EMSG("Signature field size: %zu bytes", sizeof(data->signature));

    TEE_GetObjectInfo(public_key_obj, &obj_info);
    // EMSG("Public key object size: %u bits", obj_info.objectSize);
    
    // 7. 验证签名
    // EMSG("Verifying signature...");

    // TEE_GetSystemTime(&__verify_start_time);
    result = TEE_AsymmetricVerifyDigest(verify_op, NULL, 0, data_hash, hash_len, data->signature, sizeof(data->signature));
    // TEE_GetSystemTime(&__verify_end_time);

    // __verify_start_ms = (uint64_t)__verify_start_time.seconds * 1000ULL + (uint64_t)__verify_start_time.millis;
    // __verify_end_ms = (uint64_t)__verify_end_time.seconds * 1000ULL + (uint64_t)__verify_end_time.millis;
    // __verify_elapsed_ms = (__verify_end_ms >= __verify_start_ms) ? (__verify_end_ms - __verify_start_ms) : 0;

    // EMSG("TEE_AsymmetricVerifyDigest elapsed: %" PRIu64 " ms", __verify_elapsed_ms);


    if (result == TEE_SUCCESS) {
        // EMSG("✓ Signature verification successful");
        // EMSG("✓ Data integrity verified");

        // 8. 签名验证成功后，进行权限验证
        // EMSG("===== Post-Signature Verification Processing =====");
        
        // 调用权限验证函数
        result = verify_permission((const char*)data->op_key, data->RepID);
        if (result == TEE_SUCCESS) {
            // EMSG("✓ Permission verification successful - operation authorized");
            
            // 权限验证成功后，生成贡献区块
            // EMSG("===== Generating Contribute Block =====");
            result = gen_contribute_block(data->RepID, data->op, data->op_key, data->contribute_hash, output_block);
            if (result == TEE_SUCCESS) {
                EMSG("✓ Contribute block generated successfully");
                // EMSG("✓ Block contains parent_hash, op, op_key, contribute_hash, tee_timestamp, and tee_signature");
                // show_contribute_block(output_block);
            } else {
                EMSG("✗ Failed to generate contribute block: 0x%08x", result);
            }
            // EMSG("===== Contribute Block Generation Complete =====");
        } else {
            EMSG("✗ Permission verification failed - operation denied");
        }

        // EMSG("===== Post-Signature Verification Processing Complete =====");

    } else {
        EMSG("✗ Signature verification failed: 0x%08x", result);
    }
    

cleanup:
    // EMSG("Cleaning up resources...");
    if (hash_op != TEE_HANDLE_NULL) {
        TEE_FreeOperation(hash_op);
        // EMSG("✓ Hash operation freed");
    }
    if (verify_op != TEE_HANDLE_NULL) {
        TEE_FreeOperation(verify_op);
        // EMSG("✓ Verify operation freed");
    }
    if (public_key_obj != TEE_HANDLE_NULL) {
        TEE_FreeTransientObject(public_key_obj);
        // EMSG("✓ Public key object freed");
    }
    if (data_to_verify_ptr) {
        TEE_Free(data_to_verify_ptr);
        // EMSG("✓ Data buffer freed");
    }
    
    // EMSG("=== verify_contribute_data completed with result: 0x%08x ===", result);
    return result;
}


static TEE_Result cmd_send_contribute_data(uint32_t pt, TEE_Param params[TEE_NUM_PARAMS])
{
    const uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_INPUT,
                        TEE_PARAM_TYPE_MEMREF_OUTPUT,
                        TEE_PARAM_TYPE_NONE,
                        TEE_PARAM_TYPE_NONE);
    uint8_t *input_buffer;
    uint32_t input_size;
    uint8_t *output_buffer;
    uint32_t output_size;
    uint32_t response_size;
    char response_msg[256];
    size_t actual_key_len;
    TEE_Result verify_result;
    struct contribute_data *data_ptr;
    struct contribute_block output_block;  // 添加输出区块
    
    // Check parameter types
    if (pt != exp_pt)
        return TEE_ERROR_BAD_PARAMETERS;
    
    // Get input data
    input_buffer = params[0].memref.buffer;
    input_size = params[0].memref.size;
    output_buffer = params[1].memref.buffer;
    output_size = params[1].memref.size;
    
    // Validate input
    if (!input_buffer || input_size < sizeof(struct contribute_data) || 
        !output_buffer || output_size < sizeof(struct contribute_block)) {
        EMSG("cmd_send_contribute_data: Invalid input buffer or size");
        return TEE_ERROR_BAD_PARAMETERS;
    }
    
    // 分配内存并复制数据，避免对齐问题
    data_ptr = TEE_Malloc(sizeof(struct contribute_data), TEE_MALLOC_FILL_ZERO);
    if (!data_ptr) {
        EMSG("✗ Failed to allocate memory for contribute_data");
        return TEE_ERROR_OUT_OF_MEMORY;
    }
    
    // 复制数据到新分配的内存
    TEE_MemMove(data_ptr, input_buffer, sizeof(struct contribute_data));
    
    // Output parsed data to TA log
    // EMSG("=== TA received contribute_data structure ===");
    // EMSG("Structure total size: %zu bytes", sizeof(struct contribute_data));
    // EMSG("Input buffer size: %" PRIu32 " bytes", input_size);
    // EMSG("Data pointer: %p", (void*)data_ptr);
    
    // Display data fields
    // EMSG("RepID: %" PRIu32, data_ptr->RepID);
    // EMSG("Operation: '%s'", data_ptr->op);
    
    // 显示op_key的实际长度
    // actual_key_len = strlen((char*)data_ptr->op_key);
    // EMSG("Op_key length: %zu bytes (field size: %zu bytes)", actual_key_len, sizeof(data_ptr->op_key));
    // EMSG("Op_key content: '%s'", (char*)data_ptr->op_key);
    
    // 显示contribute_hash
    // EMSG("Contribute Hash:");
    // for (int i = 0; i < 32; i++) {
    //     if (i % 16 == 0) {
    //         EMSG("  [%02d-%02d]: ", i, i + 15);
    //     }
    //     EMSG("%02x", data_ptr->contribute_hash[i]);
    //     if (i % 16 == 15) {
    //         EMSG("");  // 换行
    //     } else if (i % 4 == 3) {
    //         EMSG(" ");  // 每4个字节加一个空格
    //     }
    // }
    // if (31 % 16 != 15) {
    //     EMSG("");  // 最后一行换行
    // }
    
    // // 显示signature
    // EMSG("Signature (first 32 bytes):");
    // for (int i = 0; i < 32 && i < 256; i++) {
    //     if (i % 16 == 0) {
    //         EMSG("  [%02d-%02d]: ", i, i + 15);
    //     }
    //     EMSG("%02x", data_ptr->signature[i]);
    //     if (i % 16 == 15) {
    //         EMSG("");  // 换行
    //     } else if (i % 4 == 3) {
    //         EMSG(" ");  // 每4个字节加一个空格
    //     }
    // }
    // if (31 % 16 != 15) {
    //     EMSG("");  // 最后一行换行
    // }
    // EMSG("  ... (remaining %d bytes not shown)", 256 - 32);
    
    // 调用修改后的verify_contribute_data函数
    verify_result = verify_contribute_data(data_ptr, &output_block);
    
    if (verify_result == TEE_SUCCESS) {
        // 验证成功，将生成的contribute_block复制到输出缓冲区
        TEE_MemMove(output_buffer, &output_block, sizeof(struct contribute_block));
        params[1].memref.size = sizeof(struct contribute_block);
        
        // snprintf(response_msg, sizeof(response_msg), 
        //         "Contribute data verification successful. Block generated with %zu bytes.", 
        //         sizeof(struct contribute_block));
        // EMSG("=== %s ===", response_msg);
    } else {
        // 验证失败
        snprintf(response_msg, sizeof(response_msg), 
                "Contribute data verification failed with error: 0x%08x", verify_result);
        EMSG("=== %s ===", response_msg);
        params[1].memref.size = 0;  // 输出大小为0表示失败
    }
    
    // 清理内存
    TEE_Free(data_ptr);
    
    // EMSG("=== cmd_send_contribute_data: Successfully processed contribute_data ===");
    return verify_result;  // 返回验证结果
}









TEE_Result TA_CreateEntryPoint(void)
{
	/* Nothing to do */
	return TEE_SUCCESS;
}

void TA_DestroyEntryPoint(void)
{
	/* Nothing to do */
}

TEE_Result TA_OpenSessionEntryPoint(uint32_t __unused param_types,
					TEE_Param __unused params[4],
					void **session)
{
	struct acipher *state;

	/*
	 * Allocate and init state for the session.
	 */
	state = TEE_Malloc(sizeof(*state), 0);
	if (!state)
		return TEE_ERROR_OUT_OF_MEMORY;

	state->key = TEE_HANDLE_NULL;

	*session = state;

	return TEE_SUCCESS;
}

void TA_CloseSessionEntryPoint(void *session)
{
	struct acipher *state = session;

	TEE_FreeTransientObject(state->key);
	TEE_Free(state);
}

TEE_Result TA_InvokeCommandEntryPoint(void *session, uint32_t cmd,
				      uint32_t param_types,
				      TEE_Param params[TEE_NUM_PARAMS])
{
	switch (cmd) {
	case TA_ACIPHER_CMD_GEN_KEY:
		return cmd_gen_key(session, param_types, params);
	case TA_ACIPHER_CMD_GEN_SHA256:
		return cmd_gen_sha256(session, param_types, params);
	case TA_SECURE_STORAGE_CMD_WRITE_RAW:
		return create_raw_object(param_types, params);
	case TA_SECURE_STORAGE_CMD_READ_RAW:
		return read_raw_object(param_types, params);
	case TA_SECURE_STORAGE_CMD_DELETE_RAW:
		return delete_object(param_types, params);
	case TA_ACIPHER_CMD_TEST_TA_FUN:
		return test_ta_fun(param_types, params);
	case TA_ACIPHER_CMD_SEND_CONTRIBUTE_DATA:
		return cmd_send_contribute_data(param_types, params);
	default:
		EMSG("Command ID %#" PRIx32 " is not supported", cmd);
		return TEE_ERROR_NOT_SUPPORTED;
	}
}




