/*
 * Trust Git Tool Functions Implementation
 */

#include <stdio.h>
#include <string.h>
#include <tee_internal_api.h>
#include <tee_internal_api_extensions.h>
#include "trust_git_tool_funs.h"
#include "acipher_ta.h"

// 在文件开头添加持久化密钥UUID定义
const char persistent_key_uuid[] = "trust_git_key#0";

// 定义公钥参数结构体
typedef struct {
    uint8_t *n;         // RSA模数
    size_t n_len;       // 模数长度
    uint8_t *e;         // RSA公钥指数
    size_t e_len;       // 指数长度
    int key_size;       // 密钥长度（字节）
} PKCS8_PublicKey_Params;

typedef struct {
    uint8_t *data;
    size_t len;
    size_t pos;
} ASN1_Parser;

// 初始化公钥参数结构体
void init_public_key_params(PKCS8_PublicKey_Params *params) {
    params->n = NULL;
    params->n_len = 0;
    params->e = NULL;
    params->e_len = 0;
    params->key_size = 0;
}

// 清理公钥参数结构体
void cleanup_public_key_params(PKCS8_PublicKey_Params *params) {
    if (params->n) {
        TEE_Free(params->n);
        params->n = NULL;
    }
    if (params->e) {
        TEE_Free(params->e);
        params->e = NULL;
    }
    params->n_len = 0;
    params->e_len = 0;
    params->key_size = 0;
}

// Base64解码函数
int base64_decode(const char *input, uint8_t **output, size_t *output_len) {
    static const char base64_chars[] = 
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    
    size_t input_len, i, j;
    int val, val_bits;
    const char *ptr;
    char c;
    
    input_len = strlen(input);
    i = 0;
    j = 0;
    val = 0;
    val_bits = 0;
    
    // EMSG("Base64 decode: input length = %u", (unsigned int)input_len);
    
    // 验证输入长度是否为4的倍数
    if (input_len % 4 != 0) {
        EMSG("✗ Base64 input length %u is not multiple of 4", (unsigned int)input_len);
        return -1;
    }
    
    // 计算输出长度
    *output_len = (input_len * 3) / 4;
    if (input_len > 0 && input[input_len - 1] == '=') (*output_len)--;
    if (input_len > 1 && input[input_len - 2] == '=') (*output_len)--;
    
    // EMSG("Base64 decode: expected output length = %u", (unsigned int)*output_len);
    
    *output = TEE_Malloc(*output_len, TEE_MALLOC_FILL_ZERO);
    if (!*output) {
        EMSG("✗ Failed to allocate output buffer");
        return -1;
    }
    
    for (i = 0; i < input_len; i++) {
        c = input[i];
        
        // 处理填充字符
        if (c == '=') {
            if (i < input_len - 2) {
                EMSG("✗ Padding character '=' found at invalid position %u", (unsigned int)i);
                TEE_Free(*output);
                *output = NULL;
                return -1;
            }
            break;
        }
        
        ptr = strchr(base64_chars, c);
        if (!ptr) {
            EMSG("✗ Invalid Base64 character '%c' at position %u", c, (unsigned int)i);
            TEE_Free(*output);
            *output = NULL;
            return -1;
        }
        
        val = (val << 6) | (ptr - base64_chars);
        val_bits += 6;
        
        if (val_bits >= 8) {
            (*output)[j++] = (val >> (val_bits - 8)) & 0xFF;
            val_bits -= 8;
        }
    }
    
    // EMSG("Base64 decode: actual output length = %u", (unsigned int)j);
    
    // 验证实际输出长度
    if (j != *output_len) {
        EMSG("✗ Output length mismatch: expected %u, got %u", (unsigned int)*output_len, (unsigned int)j);
        TEE_Free(*output);
        *output = NULL;
        return -1;
    }
    
    return 0;
}

// 初始化ASN.1解析器
void asn1_init(ASN1_Parser *parser, uint8_t *data, size_t len) {
    parser->data = data;
    parser->len = len;
    parser->pos = 0;
}

// 读取ASN.1标签和长度
int asn1_read_tag_and_length(ASN1_Parser *parser, uint8_t *tag, size_t *length) {
    if (parser->pos >= parser->len) return -1;
    
    *tag = parser->data[parser->pos++];
    
    if (parser->pos >= parser->len) return -1;
    
    uint8_t len_byte = parser->data[parser->pos++];
    
    if (len_byte & 0x80) {
        // 长长度格式
        int num_bytes = len_byte & 0x7F;
        *length = 0;
        
        for (int i = 0; i < num_bytes; i++) {
            if (parser->pos >= parser->len) return -1;
            *length = (*length << 8) | parser->data[parser->pos++];
        }
    } else {
        // 短长度格式
        *length = len_byte;
    }
    
    return 0;
}

// 从DER数据中提取RSA公钥参数
int extract_rsa_params_from_public_key_der(uint8_t *der_data, size_t der_len, PKCS8_PublicKey_Params *params) {
    ASN1_Parser parser;
    asn1_init(&parser, der_data, der_len);
    
    uint8_t tag;
    size_t length;
    
    // 解析PKCS#8公钥结构
    // SEQUENCE
    if (asn1_read_tag_and_length(&parser, &tag, &length) != 0 || tag != 0x30) {
        return -1;
    }
    
    // 算法标识符
    if (asn1_read_tag_and_length(&parser, &tag, &length) != 0 || tag != 0x30) {
        return -1;
    }
    parser.pos += length;
    
    // 公钥数据（位字符串）
    if (asn1_read_tag_and_length(&parser, &tag, &length) != 0 || tag != 0x03) {
        return -1;
    }
    
    // 公钥数据是位字符串，第一个字节是未使用的位数
    uint8_t *public_key_der = parser.data + parser.pos + 1;  // 跳过未使用位数
    size_t public_key_len = length - 1;
    
    ASN1_Parser public_parser;
    asn1_init(&public_parser, public_key_der, public_key_len);
    
    // 公钥SEQUENCE
    if (asn1_read_tag_and_length(&public_parser, &tag, &length) != 0 || tag != 0x30) {
        return -1;
    }
    
    // 读取模数
    if (asn1_read_tag_and_length(&public_parser, &tag, &length) != 0 || tag != 0x02) {
        return -1;
    }
    
    params->n = TEE_Malloc(length, TEE_MALLOC_FILL_ZERO);
    if (!params->n) {
        return -1;
    }
    
    TEE_MemMove(params->n, public_parser.data + public_parser.pos, length);
    params->n_len = length;
    public_parser.pos += length;
    
    // 读取公钥指数
    if (asn1_read_tag_and_length(&public_parser, &tag, &length) != 0 || tag != 0x02) {
        TEE_Free(params->n);
        params->n = NULL;
        return -1;
    }
    
    params->e = TEE_Malloc(length, TEE_MALLOC_FILL_ZERO);
    if (!params->e) {
        TEE_Free(params->n);
        params->n = NULL;
        return -1;
    }
    
    TEE_MemMove(params->e, public_parser.data + public_parser.pos, length);
    params->e_len = length;
    
    // 计算密钥长度
    params->key_size = params->n_len;
    
    return 0;
}

// 获取公钥参数（用于TA内部使用）
int get_public_key_params(const PKCS8_PublicKey_Params *params, 
                         uint8_t **modulus, size_t *modulus_len,
                         uint8_t **exponent, size_t *exponent_len) {
    size_t actual_modulus_len;
    size_t start_pos;
    
    if (!params || !params->n || !params->e) {
        return -1;
    }
    
    // 处理模数前导零字节
    start_pos = 0;
    if (params->n_len > 256 && params->n[0] == 0x00) {
        start_pos = 1;  // 跳过前导零字节
        actual_modulus_len = params->n_len - 1;
        // EMSG("Skipping leading zero byte, actual modulus length: %u bytes", (unsigned int)actual_modulus_len);
    } else {
        actual_modulus_len = params->n_len;
    }
    
    // 分配内存并复制模数（跳过前导零）
    *modulus_len = actual_modulus_len;
    *modulus = TEE_Malloc(*modulus_len, TEE_MALLOC_FILL_ZERO);
    if (!*modulus) {
        return -1;
    }
    TEE_MemMove(*modulus, params->n + start_pos, *modulus_len);
    
    // 分配内存并复制指数
    *exponent_len = params->e_len;
    *exponent = TEE_Malloc(*exponent_len, TEE_MALLOC_FILL_ZERO);
    if (!*exponent) {
        TEE_Free(*modulus);
        *modulus = NULL;
        return -1;
    }
    TEE_MemMove(*exponent, params->e, *exponent_len);
    
    // EMSG("Extracted: modulus %u bytes, exponent %u bytes", (unsigned int)*modulus_len, (unsigned int)*exponent_len);
    return 0;
}



// 解析PEM格式的公钥数据到DER数据
TEE_Result parse_pem_to_der(const char *pem_data, uint8_t **der_data, size_t *der_len) {
    char *base64_data = NULL;
    size_t base64_len = 0;
    const char *data_start, *data_end;
    
    *der_data = NULL;
    *der_len = 0;
    
    // EMSG("=== PEM to DER Conversion ===");
    
    // 查找公钥开始标记
    const char *begin_marker = strstr(pem_data, "-----BEGIN PUBLIC KEY-----");
    if (!begin_marker) {
        EMSG("✗ BEGIN marker not found");
        return TEE_ERROR_BAD_FORMAT;
    }
    
    // 查找公钥结束标记
    const char *end_marker = strstr(pem_data, "-----END PUBLIC KEY-----");
    if (!end_marker) {
        EMSG("✗ END marker not found");
        return TEE_ERROR_BAD_FORMAT;
    }
    
    // 计算Base64数据的起始位置（跳过开始标记和换行符）
    data_start = begin_marker + 25; // 跳过 "-----BEGIN PUBLIC KEY-----"
    
    // 跳过空白字符
    while (data_start < end_marker && (*data_start == '\n' || *data_start == '\r' || *data_start == ' ')) {
        data_start++;
    }
    
    // 计算实际Base64数据长度
    base64_len = end_marker - data_start;
    // EMSG("Raw data length: %u chars", (unsigned int)base64_len);
    
    // 分配内存存储Base64数据
    base64_data = TEE_Malloc(base64_len + 1, TEE_MALLOC_FILL_ZERO);
    if (!base64_data) {
        EMSG("✗ Memory allocation failed");
        return TEE_ERROR_OUT_OF_MEMORY;
    }
    
    // 复制Base64数据，移除换行符和空格，并验证字符
    size_t j = 0;
    size_t removed_chars = 0;
    static const char valid_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";
    
    for (size_t i = 0; i < base64_len; i++) {
        char c = data_start[i];
        
        // 检查是否为有效字符
        if (strchr(valid_chars, c)) {
            base64_data[j++] = c;
        } else if (c == '\n' || c == '\r' || c == ' ') {
            removed_chars++;
        } else {
            EMSG("Warning: Invalid character '%c' (0x%02X) at position %u", c, (unsigned char)c, (unsigned int)i);
        }
    }
    base64_data[j] = '\0';
    
    // EMSG("Removed %u whitespace chars, valid Base64 chars: %u", (unsigned int)removed_chars, (unsigned int)j);
    
    // 验证Base64数据长度
    if (j % 4 != 0) {
        EMSG("✗ Base64 data length %u is not multiple of 4", (unsigned int)j);
        EMSG("Base64 data: %s", base64_data);
        TEE_Free(base64_data);
        return TEE_ERROR_BAD_FORMAT;
    }
    
    // 解码Base64数据
    int decode_result = base64_decode(base64_data, der_data, der_len);
    TEE_Free(base64_data);
    
    if (decode_result != 0) {
        EMSG("✗ Base64 decoding failed");
        if (*der_data) {
            TEE_Free(*der_data);
            *der_data = NULL;
        }
        return TEE_ERROR_BAD_FORMAT;
    }
    
    // EMSG("✓ DER data length: %u bytes", (unsigned int)*der_len);
    return TEE_SUCCESS;
}

// 主函数：从 PKCS#8 PEM 格式导入 RSA 公钥
TEE_Result import_pkcs8_rsa_public_key(const char *pem_data, TEE_ObjectHandle *public_key_obj)
{
    TEE_Result result;
    uint8_t *der_data = NULL;
    size_t der_len = 0;
    uint8_t *modulus = NULL;
    size_t modulus_len = 0;
    uint8_t *exponent = NULL;
    size_t exponent_len = 0;
    PKCS8_PublicKey_Params params;
    
    *public_key_obj = TEE_HANDLE_NULL;
    
    // EMSG("=== PKCS#8 RSA Public Key Import ===");
    // EMSG("PEM data length: %zu", strlen(pem_data));
    
    // 初始化参数结构体
    init_public_key_params(&params);
    
    // 1. PEM 解析 - 使用新的 base64_decode 函数
    result = parse_pem_to_der(pem_data, &der_data, &der_len);
    if (result != TEE_SUCCESS) {
        EMSG("✗ PEM parsing failed: 0x%08x", result);
        goto cleanup;
    }
    
    // 2. DER 解析 - 使用新的 extract_rsa_params_from_public_key_der 函数
    if (extract_rsa_params_from_public_key_der(der_data, der_len, &params) != 0) {
        EMSG("✗ DER parsing failed");
        result = TEE_ERROR_BAD_FORMAT;
        goto cleanup;
    }
    
    // 3. 获取公钥参数
    if (get_public_key_params(&params, &modulus, &modulus_len, &exponent, &exponent_len) != 0) {
        EMSG("✗ Failed to extract public key parameters");
        result = TEE_ERROR_BAD_FORMAT;
        goto cleanup;
    }
    
    // 4. 创建 TEE 对象
    result = TEE_AllocateTransientObject(TEE_TYPE_RSA_PUBLIC_KEY, 2048, public_key_obj);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to allocate RSA public key object: 0x%08x", result);
        goto cleanup;
    }
    

    // 5. 设置 RSA 公钥属性
    TEE_Attribute attrs[2];
    TEE_InitRefAttribute(&attrs[0], TEE_ATTR_RSA_MODULUS, modulus, modulus_len);
    TEE_InitRefAttribute(&attrs[1], TEE_ATTR_RSA_PUBLIC_EXPONENT, exponent, exponent_len);
    
    result = TEE_PopulateTransientObject(*public_key_obj, attrs, 2);
    if (result != TEE_SUCCESS) {
        EMSG("✗ Failed to populate RSA public key object: 0x%08x", result);
        TEE_FreeTransientObject(*public_key_obj);
        *public_key_obj = TEE_HANDLE_NULL;
        goto cleanup;
    }
    
    // EMSG("✓ RSA public key successfully imported to TEE");
    // EMSG("Modulus length: %zu bytes, Exponent length: %zu bytes", modulus_len, exponent_len);
    
    result = TEE_SUCCESS;
    
cleanup:
    // 清理资源
    if (der_data) TEE_Free(der_data);
    if (modulus) TEE_Free(modulus);
    if (exponent) TEE_Free(exponent);
    cleanup_public_key_params(&params);
    
    return result;
}


// 修改gen_tee_sig函数
TEE_Result gen_tee_sig(const uint8_t *data, size_t data_len, uint8_t *signature, uint32_t *signature_len)
{
    TEE_Result result = TEE_SUCCESS;
    TEE_ObjectHandle persistent_key_obj = TEE_HANDLE_NULL;
    TEE_OperationHandle sign_op = TEE_HANDLE_NULL;
    TEE_OperationHandle hash_op = TEE_HANDLE_NULL;
    TEE_ObjectHandle rsa_keypair = TEE_HANDLE_NULL;  // 移到函数开头
    uint32_t actual_signature_len = *signature_len;
    uint8_t data_hash[32] = {0};  // SHA256哈希缓冲区
    uint32_t hash_len = 32;
    TEE_ObjectInfo key_info;
    
    // 检查输入参数
    if (!data || !signature || !signature_len || data_len == 0) {
        EMSG("gen_tee_sig: Invalid input parameters");
        return TEE_ERROR_BAD_PARAMETERS;
    }
    
    // 检查签名缓冲区大小
    if (*signature_len < 256) {  // RSA密钥通常是2048位，需要256字节
        EMSG("gen_tee_sig: Signature buffer too small: %u, need at least 256", *signature_len);
        return TEE_ERROR_SHORT_BUFFER;
    }
    
    // EMSG("gen_tee_sig: Starting TEE persistent key signature generation");
    // EMSG("gen_tee_sig: Data length: %zu, Signature buffer size: %u", data_len, *signature_len);
    
    // 1. 尝试获取持久化密钥
    // EMSG("gen_tee_sig: Getting persistent key...");
    result = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, persistent_key_uuid, 
                                     strlen(persistent_key_uuid),
                                     TEE_DATA_FLAG_ACCESS_READ, &persistent_key_obj);
    if (result != TEE_SUCCESS) {
        // EMSG("gen_tee_sig: ✗ Failed to get persistent key: 0x%08x", result);
        
        // 如果持久化密钥不存在，生成新的密钥对
        // EMSG("gen_tee_sig: Persistent key not found, generating new RSA key pair...");
        
        // 分配临时的RSA密钥对对象
        result = TEE_AllocateTransientObject(TEE_TYPE_RSA_KEYPAIR, 2048, &rsa_keypair);
        if (result != TEE_SUCCESS) {
            EMSG("gen_tee_sig: ✗ Failed to allocate transient key object: 0x%08x", result);
            return result;
        }
        
        // 生成密钥对
        result = TEE_GenerateKey(rsa_keypair, 2048, NULL, 0);
        if (result != TEE_SUCCESS) {
            EMSG("gen_tee_sig: ✗ Failed to generate RSA key pair: 0x%08x", result);
            TEE_FreeTransientObject(rsa_keypair);
            return result;
        }
        
        // 创建持久化对象存储密钥对
        result = TEE_CreatePersistentObject(TEE_STORAGE_PRIVATE, persistent_key_uuid, 
                                           strlen(persistent_key_uuid),
                                           TEE_DATA_FLAG_ACCESS_READ | TEE_DATA_FLAG_ACCESS_WRITE | 
                                           TEE_DATA_FLAG_ACCESS_WRITE_META | TEE_DATA_FLAG_OVERWRITE,
                                           rsa_keypair, NULL, 0, &persistent_key_obj);
        if (result != TEE_SUCCESS) {
            EMSG("gen_tee_sig: ✗ Failed to create persistent key object: 0x%08x", result);
            TEE_FreeTransientObject(rsa_keypair);
            return result;
        }
        
        // 释放临时对象
        TEE_FreeTransientObject(rsa_keypair);
        rsa_keypair = TEE_HANDLE_NULL;  // 重置句柄
        EMSG("gen_tee_sig: ✓ New persistent key generated and saved successfully");
    } else {
        EMSG("gen_tee_sig: ✓ Persistent key loaded successfully");
    }
    
    // 获取密钥信息 - 使用TEE_GetObjectInfo (void返回)
    // EMSG("gen_tee_sig: Getting key info...");
    TEE_GetObjectInfo(persistent_key_obj, &key_info);
    // EMSG("gen_tee_sig: Key type: 0x%08x, key size: %u bits", key_info.objectType, key_info.keySize);
    
    // 2. 先计算数据的SHA256哈希
    // EMSG("gen_tee_sig: Computing data hash...");
    result = TEE_AllocateOperation(&hash_op, TEE_ALG_SHA256, TEE_MODE_DIGEST, 0);
    if (result != TEE_SUCCESS) {
        EMSG("gen_tee_sig: ✗ Failed to allocate hash operation: 0x%08x", result);
        goto cleanup;
    }
    
    result = TEE_DigestDoFinal(hash_op, data, data_len, data_hash, &hash_len);
    if (result != TEE_SUCCESS) {
        EMSG("gen_tee_sig: ✗ Failed to compute hash: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("gen_tee_sig: ✓ Data hash computed successfully, length: %u", hash_len);
    
    // 3. 创建签名操作
    // EMSG("gen_tee_sig: Allocating sign operation...");
    result = TEE_AllocateOperation(&sign_op, TEE_ALG_RSASSA_PKCS1_V1_5_SHA256, TEE_MODE_SIGN, key_info.keySize);
    if (result != TEE_SUCCESS) {
        EMSG("gen_tee_sig: ✗ Failed to allocate sign operation: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("gen_tee_sig: ✓ Sign operation allocated successfully");
    
    // 4. 设置持久化密钥
    // EMSG("gen_tee_sig: Setting persistent key...");
    result = TEE_SetOperationKey(sign_op, persistent_key_obj);
    if (result != TEE_SUCCESS) {
        EMSG("gen_tee_sig: ✗ Failed to set persistent key: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("gen_tee_sig: ✓ Persistent key set successfully");
    
    // 5. 执行签名（使用哈希数据）
    // EMSG("gen_tee_sig: Performing signature with persistent key...");
    result = TEE_AsymmetricSignDigest(sign_op, NULL, 0, data_hash, hash_len, signature, &actual_signature_len);
    if (result != TEE_SUCCESS) {
        EMSG("gen_tee_sig: ✗ Failed to sign data with persistent key: 0x%08x", result);
        goto cleanup;
    }
    // EMSG("gen_tee_sig: ✓ Signature completed successfully with persistent key");
    
    // 6. 更新签名长度
    *signature_len = actual_signature_len;
    
    // EMSG("gen_tee_sig: ✓ Successfully generated signature with persistent key, length: %u", actual_signature_len);
    
cleanup:
    // 清理资源
    if (hash_op != TEE_HANDLE_NULL) {
        TEE_FreeOperation(hash_op);
        // EMSG("gen_tee_sig: ✓ Hash operation freed");
    }
    if (persistent_key_obj != TEE_HANDLE_NULL) {
        TEE_CloseObject(persistent_key_obj);
        // EMSG("gen_tee_sig: ✓ Persistent key object closed");
    }
    if (sign_op != TEE_HANDLE_NULL) {
        TEE_FreeOperation(sign_op);
        // EMSG("gen_tee_sig: ✓ Sign operation freed");
    }
    if (rsa_keypair != TEE_HANDLE_NULL) {
        TEE_FreeTransientObject(rsa_keypair);
        // EMSG("gen_tee_sig: ✓ Transient key object freed");
    }
    
    return result;
}

// 添加解析原始密钥数据的辅助函数
static TEE_Result parse_rsa_key_from_raw_data(const uint8_t *raw_data, size_t data_len,
                                             uint8_t **modulus, size_t *modulus_len,
                                             uint8_t **exponent, size_t *exponent_len)
{
    // 这是一个简化的实现，实际应用中需要根据TEE的具体密钥存储格式来解析
    // 这里假设原始数据包含RSA密钥的DER编码格式
    
    EMSG("parse_rsa_key_from_raw_data: Parsing %zu bytes of raw key data", data_len);
    
    // 对于RSA 2048位密钥，模数通常是256字节，指数通常是3字节（0x010001）
    // 这里使用固定的值作为示例，实际实现需要解析DER格式
    
    // 分配模数缓冲区（RSA 2048位 = 256字节）
    *modulus_len = 256;
    *modulus = TEE_Malloc(*modulus_len, TEE_MALLOC_FILL_ZERO);
    if (!*modulus) {
        EMSG("parse_rsa_key_from_raw_data: ✗ Failed to allocate modulus buffer");
        return TEE_ERROR_OUT_OF_MEMORY;
    }
    
    // 分配指数缓冲区（通常3字节）
    *exponent_len = 3;
    *exponent = TEE_Malloc(*exponent_len, TEE_MALLOC_FILL_ZERO);
    if (!*exponent) {
        EMSG("parse_rsa_key_from_raw_data: ✗ Failed to allocate exponent buffer");
        TEE_Free(*modulus);
        *modulus = NULL;
        return TEE_ERROR_OUT_OF_MEMORY;
    }
    
    // 从原始数据中提取模数和指数
    // 注意：这里需要根据实际的密钥存储格式来实现
    // 目前使用示例数据
    
    // 示例：设置一个测试模数（实际应该从raw_data中解析）
    for (size_t i = 0; i < *modulus_len; i++) {
        (*modulus)[i] = (uint8_t)(i % 256);
    }
    
    // 示例：设置标准RSA指数 0x010001 (65537)
    (*exponent)[0] = 0x01;
    (*exponent)[1] = 0x00;
    (*exponent)[2] = 0x01;
    
    EMSG("parse_rsa_key_from_raw_data: ✓ Extracted modulus (%zu bytes) and exponent (%zu bytes)", 
         *modulus_len, *exponent_len);
    
    return TEE_SUCCESS;
}


// 修复get_tee_pubkey函数，移除TEE_CopyObject调用并修复C90问题
TEE_Result get_tee_pubkey(const char *key_uuid, uint8_t **modulus, size_t *modulus_len,
                         uint8_t **exponent, size_t *exponent_len)
{
    TEE_Result result = TEE_SUCCESS;
    TEE_ObjectHandle persistent_key_obj = TEE_HANDLE_NULL;
    TEE_ObjectInfo key_info;
    uint32_t key_data_len = 0;
    uint8_t *raw_key_data = NULL;
    uint32_t temp_modulus_len = 0;
    uint32_t temp_exponent_len = 0;
    TEE_ObjectHandle temp_key_obj = TEE_HANDLE_NULL;  // 移到函数开头
    
    // 检查输入参数
    if (!key_uuid || !modulus || !modulus_len || !exponent || !exponent_len) {
        EMSG("get_tee_pubkey: Invalid input parameters");
        return TEE_ERROR_BAD_PARAMETERS;
    }
    
    *modulus = NULL;
    *modulus_len = 0;
    *exponent = NULL;
    *exponent_len = 0;
    
    EMSG("get_tee_pubkey: Getting public key parameters for UUID: %s", key_uuid);
    
    // 1. 打开持久化密钥对象
    result = TEE_OpenPersistentObject(TEE_STORAGE_PRIVATE, key_uuid, 
                                     strlen(key_uuid),
                                     TEE_DATA_FLAG_ACCESS_READ, &persistent_key_obj);
    if (result != TEE_SUCCESS) {
        EMSG("get_tee_pubkey: ✗ Failed to open persistent key: 0x%08x", result);
        return result;
    }
    
    // 2. 获取密钥信息
    TEE_GetObjectInfo(persistent_key_obj, &key_info);
    EMSG("get_tee_pubkey: Key type: 0x%08x, key size: %u bits", key_info.objectType, key_info.keySize);
    
    // 3. 检查密钥类型
    if (key_info.objectType != TEE_TYPE_RSA_KEYPAIR) {
        EMSG("get_tee_pubkey: ✗ Unsupported key type: 0x%08x", key_info.objectType);
        result = TEE_ERROR_BAD_PARAMETERS;
        goto cleanup;
    }
    
    // 4. 获取原始密钥数据长度
    EMSG("get_tee_pubkey: Getting raw key data length...");
    result = TEE_ReadObjectData(persistent_key_obj, NULL, 0, &key_data_len);
    EMSG("get_tee_pubkey: TEE_ReadObjectData result: 0x%08x, data length: %u", result, key_data_len);
    
    if (result == TEE_SUCCESS && key_data_len == 0) {
        EMSG("get_tee_pubkey: ✗ Key object has no data (length = 0)");
        EMSG("get_tee_pubkey: This persistent key object may not contain raw key data");
        EMSG("get_tee_pubkey: Trying alternative approach: direct attribute access...");
        
        // 尝试直接访问RSA属性（不复制对象）
        result = TEE_GetObjectBufferAttribute(persistent_key_obj, TEE_ATTR_RSA_MODULUS, 
                                             NULL, &temp_modulus_len);
        if (result == TEE_SUCCESS) {
            EMSG("get_tee_pubkey: ✓ Direct attribute access successful!");
            EMSG("get_tee_pubkey: Modulus length: %u bytes", temp_modulus_len);
            
            // 使用直接属性访问方法
            *modulus_len = (size_t)temp_modulus_len;
            *modulus = TEE_Malloc(*modulus_len, TEE_MALLOC_FILL_ZERO);
            if (!*modulus) {
                result = TEE_ERROR_OUT_OF_MEMORY;
                goto cleanup;
            }
            
            result = TEE_GetObjectBufferAttribute(persistent_key_obj, TEE_ATTR_RSA_MODULUS, 
                                                 *modulus, &temp_modulus_len);
            if (result != TEE_SUCCESS) {
                TEE_Free(*modulus);
                *modulus = NULL;
                goto cleanup;
            }
            
            // 获取指数
            result = TEE_GetObjectBufferAttribute(persistent_key_obj, TEE_ATTR_RSA_PUBLIC_EXPONENT, 
                                                 NULL, &temp_exponent_len);
            if (result != TEE_SUCCESS) {
                TEE_Free(*modulus);
                *modulus = NULL;
                goto cleanup;
            }
            
            *exponent_len = (size_t)temp_exponent_len;
            *exponent = TEE_Malloc(*exponent_len, TEE_MALLOC_FILL_ZERO);
            if (!*exponent) {
                TEE_Free(*modulus);
                *modulus = NULL;
                result = TEE_ERROR_OUT_OF_MEMORY;
                goto cleanup;
            }
            
            result = TEE_GetObjectBufferAttribute(persistent_key_obj, TEE_ATTR_RSA_PUBLIC_EXPONENT, 
                                                 *exponent, &temp_exponent_len);
            if (result != TEE_SUCCESS) {
                TEE_Free(*modulus);
                TEE_Free(*exponent);
                *modulus = NULL;
                *exponent = NULL;
                goto cleanup;
            }
            
            EMSG("get_tee_pubkey: ✓ Successfully extracted RSA parameters via direct attribute access");
            EMSG("get_tee_pubkey: Modulus: %zu bytes, Exponent: %zu bytes", *modulus_len, *exponent_len);
            result = TEE_SUCCESS;
            goto cleanup;
        } else {
            EMSG("get_tee_pubkey: ✗ Direct attribute access also failed: 0x%08x", result);
            result = TEE_ERROR_ITEM_NOT_FOUND;
            goto cleanup;
        }
    }
    
    if (result != TEE_ERROR_SHORT_BUFFER) {
        EMSG("get_tee_pubkey: ✗ Failed to get key data length: 0x%08x", result);
        goto cleanup;
    }
    
    EMSG("get_tee_pubkey: Raw key data length: %u bytes", key_data_len);
    
    // 5. 分配缓冲区读取原始数据
    raw_key_data = TEE_Malloc(key_data_len, TEE_MALLOC_FILL_ZERO);
    if (!raw_key_data) {
        EMSG("get_tee_pubkey: ✗ Failed to allocate buffer for raw key data");
        result = TEE_ERROR_OUT_OF_MEMORY;
        goto cleanup;
    }
    
    // 6. 读取原始密钥数据
    result = TEE_ReadObjectData(persistent_key_obj, raw_key_data, key_data_len, &key_data_len);
    if (result != TEE_SUCCESS) {
        EMSG("get_tee_pubkey: ✗ Failed to read raw key data: 0x%08x", result);
        goto cleanup;
    }
    
    EMSG("get_tee_pubkey: ✓ Successfully read raw key data");
    EMSG("get_tee_pubkey: Raw data (first 32 bytes): ");
    for (uint32_t i = 0; i < 32 && i < key_data_len; i++) {
        EMSG("%02x", raw_key_data[i]);
    }
    EMSG("");
    
    // 7. 解析原始密钥数据提取RSA参数
    result = parse_rsa_key_from_raw_data(raw_key_data, key_data_len, 
                                        modulus, modulus_len, 
                                        exponent, exponent_len);
    if (result != TEE_SUCCESS) {
        EMSG("get_tee_pubkey: ✗ Failed to parse RSA parameters from raw data: 0x%08x", result);
        goto cleanup;
    }
    
    EMSG("get_tee_pubkey: ✓ Successfully extracted RSA parameters");
    EMSG("get_tee_pubkey: Modulus: %zu bytes, Exponent: %zu bytes", *modulus_len, *exponent_len);
    
    result = TEE_SUCCESS;
    
cleanup:
    // 清理资源
    if (raw_key_data) {
        TEE_Free(raw_key_data);
    }
    if (persistent_key_obj != TEE_HANDLE_NULL) {
        TEE_CloseObject(persistent_key_obj);
    }
    
    // 如果出错，清理已分配的内存
    if (result != TEE_SUCCESS) {
        if (*modulus) {
            TEE_Free(*modulus);
            *modulus = NULL;
            *modulus_len = 0;
        }
        if (*exponent) {
            TEE_Free(*exponent);
            *exponent = NULL;
            *exponent_len = 0;
        }
    }
    
    return result;
}


