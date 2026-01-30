#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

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
        free(params->n);
        params->n = NULL;
    }
    if (params->e) {
        free(params->e);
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
    
    size_t input_len = strlen(input);
    size_t i = 0, j = 0;
    int val = 0, val_bits = 0;
    
    // 计算输出长度
    *output_len = (input_len * 3) / 4;
    if (input_len > 0 && input[input_len - 1] == '=') (*output_len)--;
    if (input_len > 1 && input[input_len - 2] == '=') (*output_len)--;
    
    *output = malloc(*output_len);
    if (!*output) return -1;
    
    for (i = 0; i < input_len; i++) {
        char c = input[i];
        if (c == '=') break;
        
        const char *ptr = strchr(base64_chars, c);
        if (!ptr) {
            free(*output);
            return -1;
        }
        
        val = (val << 6) | (ptr - base64_chars);
        val_bits += 6;
        
        if (val_bits >= 8) {
            (*output)[j++] = (val >> (val_bits - 8)) & 0xFF;
            val_bits -= 8;
        }
    }
    
    return 0;
}

// 简单的ASN.1解析器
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
    
    printf("调试：开始解析公钥DER数据...\n");
    printf("调试：DER数据长度: %zu 字节\n", der_len);
    
    // 解析PKCS#8公钥结构
    // SEQUENCE
    if (asn1_read_tag_and_length(&parser, &tag, &length) != 0 || tag != 0x30) {
        fprintf(stderr, "错误：无效的PKCS#8公钥结构，期望SEQUENCE(0x30)，得到0x%02X\n", tag);
        return -1;
    }
    printf("调试：找到PKCS#8公钥SEQUENCE，长度: %zu\n", length);
    
    // 算法标识符
    if (asn1_read_tag_and_length(&parser, &tag, &length) != 0 || tag != 0x30) {
        fprintf(stderr, "错误：无效的算法标识符，期望SEQUENCE(0x30)，得到0x%02X\n", tag);
        return -1;
    }
    printf("调试：跳过算法标识符，长度: %zu\n", length);
    parser.pos += length;
    
    // 公钥数据（位字符串）
    if (asn1_read_tag_and_length(&parser, &tag, &length) != 0 || tag != 0x03) {
        fprintf(stderr, "错误：无效的公钥数据，期望BIT STRING(0x03)，得到0x%02X\n", tag);
        return -1;
    }
    printf("调试：找到公钥数据，长度: %zu\n", length);
    
    // 公钥数据是位字符串，第一个字节是未使用的位数
    uint8_t *public_key_der = parser.data + parser.pos + 1;  // 跳过未使用位数
    size_t public_key_len = length - 1;
    
    ASN1_Parser public_parser;
    asn1_init(&public_parser, public_key_der, public_key_len);
    
    printf("调试：开始解析公钥内部结构...\n");
    
    // 公钥SEQUENCE
    if (asn1_read_tag_and_length(&public_parser, &tag, &length) != 0 || tag != 0x30) {
        fprintf(stderr, "错误：无效的公钥结构，期望SEQUENCE(0x30)，得到0x%02X\n", tag);
        return -1;
    }
    printf("调试：找到公钥SEQUENCE，长度: %zu\n", length);
    
    // 读取模数
    if (asn1_read_tag_and_length(&public_parser, &tag, &length) != 0 || tag != 0x02) {
        fprintf(stderr, "错误：无效的模数，期望INTEGER(0x02)，得到0x%02X\n", tag);
        return -1;
    }
    printf("调试：找到模数，长度: %zu\n", length);
    
    params->n = malloc(length);
    if (!params->n) {
        fprintf(stderr, "错误：内存分配失败\n");
        return -1;
    }
    
    memcpy(params->n, public_parser.data + public_parser.pos, length);
    params->n_len = length;
    public_parser.pos += length;
    
    // 读取公钥指数
    if (asn1_read_tag_and_length(&public_parser, &tag, &length) != 0 || tag != 0x02) {
        fprintf(stderr, "错误：无效的公钥指数，期望INTEGER(0x02)，得到0x%02X\n", tag);
        return -1;
    }
    printf("调试：找到公钥指数，长度: %zu\n", length);
    
    params->e = malloc(length);
    if (!params->e) {
        fprintf(stderr, "错误：内存分配失败\n");
        return -1;
    }
    
    memcpy(params->e, public_parser.data + public_parser.pos, length);
    params->e_len = length;
    
    // 计算密钥长度
    params->key_size = params->n_len;
    
    printf("调试：成功提取RSA公钥参数\n");
    return 0;
}

// 打印公钥参数（十六进制格式）
void print_public_key_params(const PKCS8_PublicKey_Params *params) {
    if (!params || !params->n || !params->e) {
        printf("错误：无效的公钥参数\n");
        return;
    }
    
    printf("\n=== PKCS#8 公钥参数 ===\n");
    
    printf("模数 N (十六进制):\n");
    // 跳过前导零字节，只显示实际的256字节模数
    size_t start_pos = 0;
    if (params->n_len > 256 && params->n[0] == 0x00) {
        start_pos = 1;  // 跳过前导零
        printf("注意：跳过前导零字节，显示实际256字节模数\n");
    }
    
    for (size_t i = start_pos; i < params->n_len; i++) {
        printf("%02x", params->n[i]);
        if ((i - start_pos + 1) % 16 == 0) {
            printf("\n");
        } else {
            printf(" ");
        }
    }
    printf("\n\n");
    
    // 显示实际的密钥长度信息
    size_t actual_key_size = params->n_len - start_pos;
    printf("实际模数长度: %zu 字节 (%zu 位)\n", actual_key_size, actual_key_size * 8);
    
    printf("公钥指数 E (十六进制):\n");
    for (size_t i = 0; i < params->e_len; i++) {
        printf("%02x", params->e[i]);
    }
    printf("\n\n");
    
    printf("密钥长度: %d 位 (%d 字节)\n", params->key_size * 8, params->key_size);
}


// 解析PEM格式的公钥文件
int parse_pem_public_key_file(const char *filename, uint8_t **der_data, size_t *der_len) {
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        fprintf(stderr, "错误：无法打开文件 %s\n", filename);
        return -1;
    }
    
    char line[1024];
    char *base64_data = NULL;
    size_t base64_len = 0;
    int in_key_section = 0;
    
    while (fgets(line, sizeof(line), fp)) {
        // 跳过空行和注释
        if (line[0] == '\n' || line[0] == '\r') continue;
        
        // 检查是否进入公钥部分
        if (strstr(line, "-----BEGIN PUBLIC KEY-----")) {
            in_key_section = 1;
            continue;
        }
        
        // 检查是否离开公钥部分
        if (strstr(line, "-----END PUBLIC KEY-----")) {
            break;
        }
        
        // 收集Base64数据
        if (in_key_section) {
            // 移除换行符
            line[strcspn(line, "\r\n")] = 0;
            
            size_t new_len = base64_len + strlen(line);
            char *new_data = realloc(base64_data, new_len + 1);
            if (!new_data) {
                free(base64_data);
                fclose(fp);
                return -1;
            }
            
            base64_data = new_data;
            strcpy(base64_data + base64_len, line);
            base64_len = new_len;
        }
    }
    
    fclose(fp);
    
    if (!base64_data) {
        fprintf(stderr, "错误：未找到有效的PEM公钥数据\n");
        return -1;
    }
    
    // 解码Base64数据
    int ret = base64_decode(base64_data, der_data, der_len);
    free(base64_data);
    
    return ret;
}

// 从PKCS#8格式的公钥文件中提取公钥参数
int extract_pkcs8_public_key_params(const char *filename, PKCS8_PublicKey_Params *params) {
    uint8_t *der_data = NULL;
    size_t der_len = 0;
    int ret = -1;
    
    // 解析公钥文件
    if (parse_pem_public_key_file(filename, &der_data, &der_len) != 0) {
        fprintf(stderr, "错误：无法解析PEM公钥文件\n");
        return -1;
    }
    
    printf("调试：检测到PKCS#8公钥文件\n");
    
    // 从DER数据中提取RSA公钥参数
    if (extract_rsa_params_from_public_key_der(der_data, der_len, params) != 0) {
        fprintf(stderr, "错误：无法从公钥DER数据中提取RSA参数\n");
        goto cleanup;
    }
    
    ret = 0;
    printf("成功提取公钥参数：\n");
    printf("密钥长度: %d 位\n", params->key_size * 8);
    
cleanup:
    if (der_data) free(der_data);
    return ret;
}



// 主函数
int main(int argc, char *argv[]) {
    const char *keyfile = "public_key.pem";
    PKCS8_PublicKey_Params params;
    
    printf("PKCS#8 公钥参数提取工具 (纯C实现)\n");
    printf("==================================\n");
    
    // 如果命令行提供了文件名，使用提供的文件名
    if (argc > 1) {
        keyfile = argv[1];
    }
    
    printf("正在从文件 %s 中提取公钥参数...\n", keyfile);
    
    // 初始化参数结构体
    init_public_key_params(&params);
    
    // 提取公钥参数
    if (extract_pkcs8_public_key_params(keyfile, &params) == 0) {
        // 打印公钥参数
        print_public_key_params(&params);
        printf("\n公钥参数提取成功！\n");
    } else {
        printf("公钥参数提取失败！\n");
    }
    
    // 清理资源
    cleanup_public_key_params(&params);
    
    return 0;
}
