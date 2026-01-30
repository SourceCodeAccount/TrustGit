// gcc test_verify_sig.c -o test_verify_sig -lcrypto -lssl

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/rsa.h>
#include <openssl/pem.h>
#include <openssl/sha.h>
#include <openssl/err.h>

// 签名数据（新的签名数据）
unsigned char signature[256] = {
    0x4d, 0x25, 0xe9, 0x26, 0x07, 0x67, 0x39, 0x36, 0xe7, 0xc2, 0x6c, 0x6e, 0x75, 0x40, 0xcd, 0xce,
    0xed, 0xc3, 0x6c, 0xab, 0xd3, 0xc3, 0xc2, 0x09, 0xcd, 0xc9, 0x73, 0x3a, 0x3f, 0xc9, 0x0a, 0x90,
    0x50, 0x66, 0x20, 0x68, 0x4a, 0xf8, 0xaf, 0x83, 0xde, 0x88, 0x57, 0xe2, 0x0e, 0x42, 0x3c, 0x08,
    0x6f, 0xbb, 0x73, 0xdd, 0x50, 0xad, 0xc6, 0xcb, 0x68, 0xc0, 0x31, 0xd3, 0xc8, 0x78, 0x39, 0x37,
    0x46, 0x0f, 0x74, 0xf0, 0x9b, 0x20, 0x89, 0x1a, 0xad, 0xdd, 0x6c, 0x7d, 0x91, 0x7d, 0xbe, 0xdc,
    0x57, 0x20, 0xa3, 0x4c, 0xcf, 0xcc, 0x92, 0x4c, 0x63, 0x61, 0xe2, 0xb0, 0x63, 0xf4, 0x44, 0x11,
    0x5b, 0x34, 0xdb, 0x1d, 0x1f, 0x5c, 0xdd, 0x19, 0x45, 0x40, 0x9e, 0x80, 0x98, 0x31, 0x0a, 0x0b,
    0x14, 0xaf, 0xa1, 0x12, 0xb9, 0x12, 0x5d, 0x38, 0xbb, 0xd2, 0x53, 0x55, 0x11, 0xea, 0x5d, 0xa9,
    0x09, 0x48, 0xa0, 0x0a, 0xa2, 0x87, 0xfc, 0x63, 0x0a, 0x7e, 0xc5, 0x94, 0x1f, 0x81, 0x88, 0xbd,
    0x3b, 0x99, 0x43, 0x48, 0x35, 0xc4, 0xdc, 0x6c, 0xe2, 0x88, 0x79, 0x75, 0xac, 0x30, 0x19, 0xf9,
    0xf7, 0x52, 0x50, 0xe2, 0xdc, 0x32, 0x15, 0xcd, 0xec, 0x0c, 0xb6, 0xfd, 0x44, 0x56, 0xf6, 0x1f,
    0x16, 0x70, 0x5f, 0x4a, 0xce, 0x20, 0xe3, 0x39, 0x6f, 0x3f, 0x50, 0x39, 0x35, 0x35, 0x33, 0xa3,
    0xd3, 0xf9, 0xc2, 0x13, 0x88, 0x63, 0xa1, 0xb4, 0xa8, 0xda, 0xfe, 0x7f, 0x3e, 0x96, 0xdc, 0xc5,
    0x7f, 0x9c, 0xf9, 0x8a, 0x8e, 0x54, 0x81, 0xf4, 0x50, 0x41, 0xb1, 0x9c, 0xf1, 0x69, 0x1a, 0x44,
    0xd4, 0x8c, 0xb0, 0xbc, 0x56, 0xef, 0xb3, 0x40, 0xc5, 0xcc, 0xd8, 0xd0, 0xf7, 0xb4, 0x99, 0x72,
    0x71, 0x69, 0x03, 0x0e, 0x35, 0xa0, 0x7c, 0x83, 0xd5, 0x3e, 0x9f, 0x34, 0x69, 0x91, 0x75, 0x51
};

// 测试数据（需要与签名时使用的数据一致）
char test_data[] = "test data for signature verification";

void print_hex(const char* label, const unsigned char* data, size_t len) {
    printf("%s (%zu bytes):\n", label, len);
    for (size_t i = 0; i < len; i++) {
        printf("%02x ", data[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n\n");
}

// 解析PKCS#1 v1.5填充格式，提取哈希值
int extract_hash_from_pkcs1_v1_5(const unsigned char* decrypted, int decrypted_len, unsigned char* hash, int* hash_len) {
    if (decrypted_len < 11) {
        printf("❌ 解密后的数据太短，无法解析PKCS#1 v1.5填充\n");
        return 0;
    }
    
    // 检查PKCS#1 v1.5填充格式
    if (decrypted[0] != 0x00 || decrypted[1] != 0x01) {
        printf("❌ 不是PKCS#1 v1.5填充格式\n");
        return 0;
    }
    
    // 查找分隔符0x00
    int separator_pos = -1;
    for (int i = 2; i < decrypted_len; i++) {
        if (decrypted[i] == 0x00) {
            separator_pos = i;
            break;
        }
    }
    
    if (separator_pos == -1) {
        printf("❌ 找不到PKCS#1填充分隔符\n");
        return 0;
    }
    
    // 检查填充字节是否都是0xFF
    for (int i = 2; i < separator_pos; i++) {
        if (decrypted[i] != 0xFF) {
            printf("❌ PKCS#1填充格式不正确\n");
            return 0;
        }
    }
    
    // 提取哈希值
    int hash_start = separator_pos + 1;
    int hash_size = decrypted_len - hash_start;
    
    if (hash_size <= 0) {
        printf("❌ 哈希值长度为0或负数\n");
        return 0;
    }
    
    // 复制哈希值
    memcpy(hash, decrypted + hash_start, hash_size);
    *hash_len = hash_size;
    
    printf("✅ 成功提取哈希值 (PKCS#1 v1.5格式)，长度: %d bytes\n", hash_size);
    return 1;
}

// 解析PKCS#1 v2.0格式，提取哈希值（OpenSSL自动转换后的格式）
int extract_hash_from_pkcs1_v2_0(const unsigned char* decrypted, int decrypted_len, unsigned char* hash, int* hash_len) {
    if (decrypted_len < 35) { // 最小长度：序列头(2) + 算法标识(15) + 哈希值(32)
        printf("❌ 解密后的数据太短，无法解析PKCS#1 v2.0格式\n");
        return 0;
    }
    
    // 检查是否是SEQUENCE
    if (decrypted[0] != 0x30) {
        printf("❌ 不是SEQUENCE结构\n");
        return 0;
    }
    
    // 查找哈希值的OCTET STRING标记 (04 20)
    int hash_start = -1;
    for (int i = 0; i < decrypted_len - 2; i++) {
        if (decrypted[i] == 0x04 && decrypted[i+1] == 0x20) {
            hash_start = i + 2;
            break;
        }
    }
    
    if (hash_start == -1) {
        printf("❌ 找不到哈希值标记 (04 20)\n");
        return 0;
    }
    
    // 提取32字节的哈希值
    if (hash_start + 32 <= decrypted_len) {
        memcpy(hash, decrypted + hash_start, 32);
        *hash_len = 32;
        printf("✅ 成功提取哈希值 (PKCS#1 v2.0格式)，长度: %d bytes\n", 32);
        return 1;
    }
    
    printf("❌ 哈希值长度不足\n");
    return 0;
}

// 智能解析PKCS#1格式，自动检测版本
int extract_hash_from_pkcs1(const unsigned char* decrypted, int decrypted_len, unsigned char* hash, int* hash_len) {
    printf("🔍 检测PKCS#1格式版本...\n");
    
    // 首先尝试PKCS#1 v1.5格式
    if (decrypted_len >= 11 && decrypted[0] == 0x00 && decrypted[1] == 0x01) {
        printf(" 检测到PKCS#1 v1.5格式\n");
        return extract_hash_from_pkcs1_v1_5(decrypted, decrypted_len, hash, hash_len);
    }
    
    // 然后尝试PKCS#1 v2.0格式
    if (decrypted_len >= 35 && decrypted[0] == 0x30) {
        printf(" 检测到PKCS#1 v2.0格式 (OpenSSL自动转换)\n");
        return extract_hash_from_pkcs1_v2_0(decrypted, decrypted_len, hash, hash_len);
    }
    
    printf("❌ 无法识别的PKCS#1格式\n");
    return 0;
}

int main() {
    printf("=== RSA 签名解密程序 (RSASSA-PKCS1-v1_5) ===\n\n");
    
    // 1. 显示签名数据
    print_hex("签名数据", signature, sizeof(signature));
    
    // 2. 尝试读取公钥文件
    FILE* pubkey_file = fopen("public_key.pem", "r");
    if (!pubkey_file) {
        printf("❌ 无法打开 public_key.pem 文件\n");
        printf("请确保 public_key.pem 文件在当前目录下\n");
        return 1;
    }
    
    // 3. 读取PEM格式的公钥
    RSA* rsa = PEM_read_RSA_PUBKEY(pubkey_file, NULL, NULL, NULL);
    fclose(pubkey_file);
    
    if (!rsa) {
        printf("❌ 无法读取公钥文件\n");
        ERR_print_errors_fp(stdout);
        return 1;
    }
    
    printf("✅ 成功读取公钥\n");
    printf("RSA密钥长度: %d bits\n", RSA_size(rsa) * 8);
    
    // 4. 使用公钥解密签名
    unsigned char* decrypted = malloc(RSA_size(rsa));
    if (!decrypted) {
        printf("❌ 内存分配失败\n");
        RSA_free(rsa);
        return 1;
    }
    
    int decrypted_len = RSA_public_decrypt(sizeof(signature), signature, decrypted, rsa, RSA_PKCS1_PADDING);
    
    if (decrypted_len == -1) {
        printf("❌ 签名解密失败\n");
        ERR_print_errors_fp(stdout);
        free(decrypted);
        RSA_free(rsa);
        return 1;
    }
    
    printf("✅ 签名解密成功，解密后长度: %d bytes\n", decrypted_len);
    print_hex("解密后的数据", decrypted, decrypted_len);
    
    // 5. 从解密后的数据中提取哈希值
    unsigned char extracted_hash[64]; // 足够大的缓冲区
    int extracted_hash_len;
    
    if (extract_hash_from_pkcs1(decrypted, decrypted_len, extracted_hash, &extracted_hash_len)) {
        printf("✅ 从签名中提取的哈希值:\n");
        print_hex("提取的哈希值", extracted_hash, extracted_hash_len);
        
        // 6. 计算测试数据的SHA256哈希进行对比
        unsigned char calculated_hash[SHA256_DIGEST_LENGTH];
        SHA256((unsigned char*)test_data, strlen(test_data), calculated_hash);
        
        printf("✅ 测试数据的SHA256哈希:\n");
        print_hex("计算的哈希值", calculated_hash, SHA256_DIGEST_LENGTH);
        
        // 7. 比较两个哈希值
        if (extracted_hash_len == SHA256_DIGEST_LENGTH && 
            memcmp(extracted_hash, calculated_hash, SHA256_DIGEST_LENGTH) == 0) {
            printf("✅ 哈希值匹配！签名验证成功！\n");
            printf("🎯 这是基于 RSASSA-PKCS1-v1_5 算法的有效签名\n");
        } else {
            printf("❌ 哈希值不匹配！签名验证失败！\n");
            printf("可能的原因：\n");
            printf("1. 测试数据与签名时使用的数据不一致\n");
            printf("2. 签名算法不是SHA256\n");
            printf("3. 签名数据损坏\n");
            printf("4. 需要确认签名时使用的原始数据\n");
        }
    } else {
        printf("❌ 无法从签名中提取哈希值\n");
        printf("💡 提示：请检查签名是否使用正确的RSASSA-PKCS1-v1_5算法\n");
    }
    
    // 8. 清理
    free(decrypted);
    RSA_free(rsa);
    
    return 0;
} 

