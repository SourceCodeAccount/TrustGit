#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/sha.h>
#include <time.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <errno.h>
#include "../ta/include/acipher_ta.h"


typedef struct {
    const char *server_ip;
    int port;
    int idx;
    const char *log_path;
} client_task_t;




static void show_contribute_block(const struct contribute_block *block)
{
    if (!block) {
        printf("show_contribute_block: null block\n");
        return;
    }

    printf("\n===== contribute_block =====\n");

    // parent_hash
    printf("parent_hash (32 bytes): ");
    for (int i = 0; i < 32; i++) {
        printf("%02x", block->parent_hash[i]);
        if ((i + 1) % 16 == 0) printf(" ");
    }
    printf("\n");

    // op
    printf("op: %s\n", block->op);

    // op_key (print actual length, treat as text)
    size_t op_key_len = strnlen((const char *)block->op_key, sizeof(block->op_key));
    printf("op_key length: %zu bytes\n", op_key_len);
    printf("op_key content:\n");
    printf("%.*s\n", (int)op_key_len, (const char *)block->op_key);

    // contribute_hash
    printf("contribute_hash (32 bytes): ");
    for (int i = 0; i < 32; i++) {
        printf("%02x", block->contribute_hash[i]);
        if ((i + 1) % 16 == 0) printf(" ");
    }
    printf("\n");

    // tee_timestamp (as text)
    size_t ts_len = strnlen((const char *)block->tee_timestamp, sizeof(block->tee_timestamp));
    printf("tee_timestamp: %.*s\n", (int)ts_len, (const char *)block->tee_timestamp);

    // tee_signature (full 256 bytes)
    printf("tee_signature (256 bytes):");
    for (int i = 0; i < 256; i++) {
        printf("%02x", block->tee_signature[i]);
        if ((i + 1) % 8 == 0) printf(" ");
    }
    printf("\n");

    // sizes
    printf("sizeof(contribute_block): %zu bytes\n", sizeof(struct contribute_block));
    printf("  parent_hash: %zu, op: %zu, op_key: %zu, contribute_hash: %zu, tee_timestamp: %zu, tee_signature: %zu\n",
           sizeof(block->parent_hash), sizeof(block->op), sizeof(block->op_key),
           sizeof(block->contribute_hash), sizeof(block->tee_timestamp), sizeof(block->tee_signature));
    printf("===== end contribute_block =====\n");
}

static void show_contribute_data(const struct contribute_data *data)
{
	printf("\n=== contribute_data structure ===\n");
	printf("RepID: %u\n", data->RepID);
	printf("Operation: %s\n", data->op);
	printf("Public key size: %zu bytes\n", sizeof(data->op_key));
	printf("%.*s\n", (int)sizeof(data->op_key), (const char *)data->op_key);
	
	printf("Contribute hash: ");
	for (int i = 0; i < 16; i++) {
		printf("%02x", data->contribute_hash[i]);
	}
	printf("\n");	
	printf("Signature size: %zu bytes\n", sizeof(data->signature));
	printf("Signature: ");
	for (int i = 0; i < 256; i++) {
        printf("%02x", data->signature[i]);
        if ((i + 1) % 8 == 0) printf(" ");
    }
	printf("\n");
	printf("===== end contribute_data structure ====\n");
}

static struct contribute_data gen_contribue_data(void)	
{
	// printf("\n=== Generate contribute_data structure ===\n");
	
	// Declare contribute_data structure
	struct contribute_data data = {0};
	
	// Set RepID (example value)
	data.RepID = 12345;
	// printf("RepID: %u\n", data.RepID);
	
	// Set operation string
	strcpy(data.op, "PUSH");
	// printf("Operation: %s\n", data.op);
	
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
	
	// printf("Public key file size: %ld bytes\n", bytes_read);
	// printf("Public key data read into op_key field (PEM format)\n");
	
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
	// printf("=== Data to Sign Information ===\n");
	// printf("Total data length: %zu bytes\n", data_len);
	// printf("RepID length: %zu bytes\n", sizeof(data.RepID));
	// printf("op length: %zu bytes\n", strlen(data.op));
	// printf("op_key length: %zu bytes\n", bytes_read);
	// printf("contribute_hash length: %d bytes\n", SHA256_DIGEST_LENGTH);


	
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
	// printf("\n=== contribute_data structure content ===\n");
	// printf("RepID: %u\n", data.RepID);
	// printf("Operation: %s\n", data.op);
	// printf("Public key size: %zu bytes (PEM format)\n", bytes_read);
	
	// printf("Public key: %s\n", data.op_key);

	// // Reorganize hash output
	// printf("Contribute hash size: %zu bytes\n", sizeof(data.contribute_hash));
	// printf("Contribute hash (full 32 bytes): ");
	// for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
	// 	printf("%02x", data.contribute_hash[i]);
	// 	if ((i + 1) % 8 == 0) {
	// 		printf(" "); // Add space every 8 bytes
	// 	}
	// }
	// printf("\n");

	// // Reorganize signature output
	// printf("Signature size: %zu bytes\n", sizeof(data.signature));
	// printf("Signature (full 256 bytes): ");
	// for (int i = 0; i < 256; i++) {
	// 	printf("%02x", data.signature[i]);
	// 	if ((i + 1) % 16 == 0) {
	// 		printf(" "); // Add space every 16 bytes
	// 	}
	// }
	// // printf("\n");
	
	printf("\n====contribute_data structure generation completed!====\n");
	// printf("Note: Public key saved in PEM format, including full header and footer identifiers\n");
	
	return data; // Return generated structure
}



// ========== 简易 JSON 解析与编码工具 ==========
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static size_t hex_to_bytes(const char *hex, unsigned char *out, size_t out_max)
{
    size_t out_len = 0;
    int high = -1;
    for (const char *p = hex; *p; ++p) {
        char ch = *p;
        if (ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t') continue;
        int v = hex_nibble(ch);
        if (v < 0) break;
        if (high < 0) high = v; else {
            if (out_len >= out_max) break;
            out[out_len++] = (unsigned char)((high << 4) | v);
            high = -1;
        }
    }
    return out_len;
}

static int decode_base64_strict(const char *b64_in, unsigned char *out, size_t out_max)
{
    if (!b64_in || !out || out_max == 0) return -1;
    size_t in_len = strlen(b64_in);
    char *clean = (char *)malloc(in_len + 1);
    if (!clean) return -1;
    size_t cpos = 0;
    for (size_t i = 0; i < in_len; ++i) {
        char ch = b64_in[i];
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch == '+' || ch == '/' || ch == '=') {
            clean[cpos++] = ch;
        }
    }
    clean[cpos] = '\0';

    size_t max_dec = (cpos / 4) * 3 + 3;
    unsigned char *tmp = (unsigned char *)malloc(max_dec);
    if (!tmp) { free(clean); return -1; }

    int decoded = EVP_DecodeBlock(tmp, (const unsigned char *)clean, (int)cpos);
    if (decoded < 0) { free(tmp); free(clean); return -1; }

    size_t pad = 0;
    if (cpos >= 1 && clean[cpos - 1] == '=') pad++;
    if (cpos >= 2 && clean[cpos - 2] == '=') pad++;
    size_t actual = (size_t)decoded - pad;
    if (actual > out_max) actual = out_max;
    memcpy(out, tmp, actual);
    free(tmp);
    free(clean);
    return (int)actual;
}

static int extract_json_string_value(const char *json, const char *key, char *out, size_t out_size, int allow_multiline)
{
    if (!json || !key || !out || out_size == 0) return -1;
    out[0] = '\0';

    char pattern[128];
    snprintf(pattern, sizeof(pattern), "\"%s\"", key);
    const char *kpos = strstr(json, pattern);
    if (!kpos) return -1;
    const char *colon = strchr(kpos + strlen(pattern), ':');
    if (!colon) return -1;

    const char *p = colon + 1;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return -1;

    int triple = 0;
    if (allow_multiline && p[1] == '"' && p[2] == '"') { triple = 1; p += 3; }
    else { p += 1; }

    size_t w = 0;
    if (triple) {
        while (*p && !(p[0] == '"' && p[1] == '"' && p[2] == '"')) {
            char ch = *p++;
            if (ch == '\r') continue;
            if (w + 1 < out_size) out[w++] = ch;
        }
        if (p[0] == '"' && p[1] == '"' && p[2] == '"') p += 3; else return -1;
    } else {
        while (*p && *p != '"') {
            char ch = *p++;
            if (ch == '\\' && *p) {
                char esc = *p++;
                switch (esc) {
                    case 'n': ch = '\n'; break;
                    case 'r': ch = '\r'; break;
                    case 't': ch = '\t'; break;
                    case '"': ch = '"'; break;
                    case '\\': ch = '\\'; break;
                    default: ch = esc; break;
                }
            }
            if (ch == '\r') continue;
            if (w + 1 < out_size) out[w++] = ch;
        }
        if (*p == '"') p += 1; else return -1;
    }
    out[w] = '\0';
    return 0;
}

static void print_hex_bytes(const char *label, const unsigned char *buf, size_t len)
{
    if (label) printf("%s (%zu bytes): ", label, len);
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", buf[i]);
        if ((i + 1) % 32 == 0) printf(" ");
    }
    printf("\n");
}

// 解析内存中的 JSON 文本为 contribute_data
static struct contribute_data parser_contribute_data_from_string(const char *json)
{
    struct contribute_data out = (struct contribute_data){0};
    if (!json) return out;

    char rep_buf[64];
    if (extract_json_string_value(json, "repId", rep_buf, sizeof(rep_buf), 0) == 0) {
        unsigned long v = strtoul(rep_buf, NULL, 10);
        out.RepID = (uint32_t)v;
    } else {
        fprintf(stderr, "parser_contribute_data_from_string: missing repId\n");
    }

    char op_buf[64];
    if (extract_json_string_value(json, "op", op_buf, sizeof(op_buf), 0) == 0) {
        strncpy(out.op, op_buf, sizeof(out.op) - 1);
        out.op[sizeof(out.op) - 1] = '\0';
    } else {
        fprintf(stderr, "parser_contribute_data_from_string: missing op\n");
    }

    char opkey_buf[2048];
    if (extract_json_string_value(json, "opKey", opkey_buf, sizeof(opkey_buf), 1) == 0) {
        size_t klen = strlen(opkey_buf);
        if (klen >= sizeof(out.op_key)) klen = sizeof(out.op_key) - 1;
        memcpy(out.op_key, opkey_buf, klen);
        out.op_key[klen] = '\0';
    } else {
        fprintf(stderr, "parser_contribute_data_from_string: missing opKey\n");
    }

    char hash_buf[129];
    if (extract_json_string_value(json, "commitHash", hash_buf, sizeof(hash_buf), 0) == 0) {
        unsigned char tmp[64];
        size_t n = hex_to_bytes(hash_buf, tmp, sizeof(tmp));
        if (n >= 32) memcpy(out.contribute_hash, tmp, 32);
        else if (n > 0) { memcpy(out.contribute_hash, tmp, n); memset(out.contribute_hash + n, 0, 32 - n); }
        else fprintf(stderr, "parser_contribute_data_from_string: invalid commitHash\n");
    } else {
        fprintf(stderr, "parser_contribute_data_from_string: missing commitHash\n");
    }

    char sig_b64[8192];
    if (extract_json_string_value(json, "signature", sig_b64, sizeof(sig_b64), 1) == 0) {
        unsigned char sig_bin[512];
        int slen = decode_base64_strict(sig_b64, sig_bin, sizeof(sig_bin));
        if (slen > 0) {
            size_t cp = (slen > sizeof(out.signature)) ? sizeof(out.signature) : (size_t)slen;
            memcpy(out.signature, sig_bin, cp);
            if (cp < sizeof(out.signature)) memset(out.signature + cp, 0, sizeof(out.signature) - cp);
            print_hex_bytes("signature(hex)", out.signature, sizeof(out.signature));
        } else {
            fprintf(stderr, "parser_contribute_data_from_string: signature base64 decode failed\n");
        }
    } else {
        fprintf(stderr, "parser_contribute_data_from_string: missing signature\n");
    }

    return out;
}

// 从文件读取 JSON 并解析
static struct contribute_data parser_contribute_data(const char *filepath)
{
    struct contribute_data empty = (struct contribute_data){0};
    if (!filepath) return empty;

    FILE *fp = fopen(filepath, "rb");
    if (!fp) {
        fprintf(stderr, "parser_contribute_data: cannot open file %s\n", filepath);
        return empty;
    }
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return empty; }
    long size = ftell(fp);
    if (size < 0) { fclose(fp); return empty; }
    rewind(fp);
    char *buf = (char *)malloc((size_t)size + 1);
    if (!buf) { fclose(fp); return empty; }
    size_t rd = fread(buf, 1, (size_t)size, fp);
    fclose(fp);
    buf[rd] = '\0';

    struct contribute_data out = parser_contribute_data_from_string(buf);
    free(buf);
    return out;
}


static void append_timing_csv(const char *path,
				  int client_idx,
				  const char *server_ip,
				  int port,
				  long long setup_ns,
				  long long send_ns,
				  long long waitrecv_ns,
				  long long rtt_ns,
				  long long teardown_ns,
				  long long total_ns)
{
	if (!path || !*path) return;

	int fd = open(path, O_CREAT | O_WRONLY | O_APPEND, 0644);
	if (fd < 0) return;

	if (flock(fd, LOCK_EX) != 0) {
		close(fd);
		return;
	}

	struct stat st;
	int need_header = 0;
	if (fstat(fd, &st) == 0) {
		if (st.st_size == 0) need_header = 1;
	} else {
		need_header = 1;
	}

	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	unsigned long long epoch_ms = (unsigned long long)ts.tv_sec * 1000ULL + (unsigned long long)ts.tv_nsec / 1000000ULL;
	pid_t pid = getpid();

	if (need_header) {
		const char *header = "epoch_ms,pid,idx,server,port,setup_ms,send_ms,waitrecv_ms,rtt_ms,teardown_ms,total_ms\n";
		(void)write(fd, header, (int)strlen(header));
	}

	char line[512];
	int n = snprintf(line, sizeof(line),
			 "%llu,%d,%d,%s,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n",
			 epoch_ms,
			 (int)pid,
			 client_idx,
			 server_ip ? server_ip : "",
			 port,
			 (double)(setup_ns / 1e6),
			 (double)(send_ns / 1e6),
			 (double)(waitrecv_ns / 1e6),
			 (double)(rtt_ns / 1e6),
			 (double)(teardown_ns / 1e6),
			 (double)(total_ns / 1e6));
	if (n > 0) {
		(void)write(fd, line, (size_t)n);
	}

	flock(fd, LOCK_UN);
	close(fd);
}

int run_contribute_client(const char *server_ip, int port, int client_idx, const char *log_path)
{
    printf("=== Multi-Operation Test Client ===\n");

	printf("----prepare opcode and send_data----\n");
	uint32_t opcode = OPCODE_CONTRIBUTE_DATA;
    struct contribute_data contribute_req = gen_contribue_data();
    contribute_req.op[sizeof(contribute_req.op) - 1] = '\0';
    printf("[DEBUG] opcode = %u (0x%08x)\n", opcode, opcode);


    printf("Connecting to server: %s:%d\n", server_ip, port);

    int sock = -1;
    struct sockaddr_in serv_addr;
    struct timespec t0, t1, t2, t3, t4;

    clock_gettime(CLOCK_MONOTONIC, &t0);

    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        perror("Socket creation error");
        return -1;
    }

    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(port);

    if (inet_pton(AF_INET, server_ip, &serv_addr.sin_addr) <= 0) {
        perror("Invalid address/Address not supported");
        close(sock);
        return -1;
    }

    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        perror("Connection failed");
        close(sock);
        return -1;
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("✓ Connected to server %s:%d\n", server_ip, port);

    printf("\n=== Testing Operation 1: Contribute Data ===\n");
   

    ssize_t bytes_sent = write(sock, &opcode, sizeof(uint32_t));
    if (bytes_sent != sizeof(uint32_t)) {
        perror("Failed to send operation code");
        close(sock);
        return -1;
    }

    bytes_sent = write(sock, &contribute_req, sizeof(struct contribute_data));
    if (bytes_sent != sizeof(struct contribute_data)) {
        perror("Failed to send contribute_data");
        close(sock);
        return -1;
    }

    clock_gettime(CLOCK_MONOTONIC, &t2);
    printf("✓ Sent contribute_data request\n");

    struct contribute_block contribute_resp;
    ssize_t bytes_received = read(sock, &contribute_resp, sizeof(struct contribute_block));
    if (bytes_received != sizeof(struct contribute_block)) {
        perror("Failed to receive contribute_block");
        close(sock);
        return -1;
    }

    clock_gettime(CLOCK_MONOTONIC, &t3);
    printf("✓ Received contribute_block response\n");

    close(sock);
    clock_gettime(CLOCK_MONOTONIC, &t4);

    long long setup_ns    = (t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec);
    long long send_ns     = (t2.tv_sec - t1.tv_sec) * 1000000000LL + (t2.tv_nsec - t1.tv_nsec);
    long long waitrecv_ns = (t3.tv_sec - t2.tv_sec) * 1000000000LL + (t3.tv_nsec - t2.tv_nsec);
    long long rtt_ns      = (t3.tv_sec - t1.tv_sec) * 1000000000LL + (t3.tv_nsec - t1.tv_nsec);
    long long teardown_ns = (t4.tv_sec - t3.tv_sec) * 1000000000LL + (t4.tv_nsec - t3.tv_nsec);
    long long total_ns    = (t4.tv_sec - t0.tv_sec) * 1000000000LL + (t4.tv_nsec - t0.tv_nsec);

    printf("Total round-trip time (incl. connect/close): %.3f ms\n", total_ns / 1e6);
    printf("  Setup (socket+connect): %.3f ms\n", setup_ns / 1e6);
    printf("  Send only: %.3f ms\n", send_ns / 1e6);
    printf("  Wait+recv: %.3f ms\n", waitrecv_ns / 1e6);
    printf("  RTT (send->resp): %.3f ms\n", rtt_ns / 1e6);
    printf("  Teardown (close): %.3f ms\n", teardown_ns / 1e6);

	/* 记录到文件（若提供） */
	if (log_path && *log_path) {
		append_timing_csv(log_path, client_idx, server_ip, port,
					   setup_ns, send_ns, waitrecv_ns, rtt_ns, teardown_ns, total_ns);
	}

    // show_contribute_block(&contribute_resp);
    printf("\n=== All tests completed ===\n");
    return 0;
}

static void *client_thread(void *arg)
{
    client_task_t *t = (client_task_t *)arg;
    int rc = run_contribute_client(t->server_ip, t->port, t->idx, t->log_path);
    if (rc != 0) {
        fprintf(stderr, "[thread %d] run_contribute_client failed: %d\n", t->idx, rc);
    }
    return NULL;
}

int run_concurrent_clients(const char *server_ip, int port, int count, const char *log_path)
{
    if (count <= 0) count = 1;

    pthread_t *ths = (pthread_t *)calloc(count, sizeof(pthread_t));
    client_task_t *tasks = (client_task_t *)calloc(count, sizeof(client_task_t));

    /* 目标：在 1 秒内均匀触发 N 个线程 */
    long long interval_ns = 1000000000LL / count;  /* 平均间隔 */
    if (interval_ns < 0) interval_ns = 0;
    struct timespec req;
    req.tv_sec = (time_t)(interval_ns / 1000000000LL);
    req.tv_nsec = (long)(interval_ns % 1000000000LL);

    for (int i = 0; i < count; ++i) {
        tasks[i].server_ip = server_ip;
        tasks[i].port = port;
        tasks[i].idx = i;
        tasks[i].log_path = log_path;
        int err = pthread_create(&ths[i], NULL, client_thread, &tasks[i]);
        if (err) {
            fprintf(stderr, "pthread_create failed at %d: %d\n", i, err);
        }
        /* 均匀分布创建时间点：相邻线程之间延迟 interval */
        if (i < count - 1 && (req.tv_sec > 0 || req.tv_nsec > 0)) {
            struct timespec rem = req;
            while (nanosleep(&rem, &rem) == -1 && errno == EINTR) {
                /* 被信号打断则继续睡完剩余时间 */
            }
        }
    }

    for (int i = 0; i < count; ++i) {
        if (ths[i]) pthread_join(ths[i], NULL);
    }

    free(ths);
    free(tasks);
    return 0;
}


int main(int argc, char *argv[]) {
    if (argc < 2 || argc > 4) {
        printf("Usage: %s <server_ip> [concurrency] [log_file]\n", argv[0]);
        printf("Example: %s 127.0.0.1 10 timings.csv\n", argv[0]);
        return 1;
    }

    // // 解析本地 JSON 文件为 contribute_data
    // struct contribute_data con_data = parser_contribute_data("con_payload.json");
	// show_contribute_data(&con_data);

	// return 0;
    // 保留原本的联网逻辑（如需并发在第三个参数传 N）
    const char *server_ip = argv[1];
    int port = 9100;
    int concurrency = (argc >= 3) ? atoi(argv[2]) : 1;
    const char *log_path = (argc >= 4) ? argv[3] : NULL;

    if (concurrency <= 1) {
        return run_contribute_client(server_ip, port, 0, log_path);
    } else {
        return run_concurrent_clients(server_ip, port, concurrency, log_path);
    }
}



// static void test_contribute_data(int sock) {
//     printf("\n=== Testing Operation 1: Contribute Data ===\n");

//     uint32_t opcode = OPCODE_CONTRIBUTE_DATA;   // 正确常量名，值=1
//     struct contribute_data contribute_req = gen_contribue_data();
//     contribute_req.op[sizeof(contribute_req.op) - 1] = '\0';

//     // 调试打印
//     printf("[DEBUG] opcode = %u (0x%08x)\n", opcode, opcode);

//     struct timespec ts_start, ts_after_send, ts_end;

//     // 起始时间
//     clock_gettime(CLOCK_MONOTONIC, &ts_start);

//     // 先发操作码（注意发送的是 opcode 变量本身）
//     ssize_t bytes_sent = write(sock, &opcode, sizeof(uint32_t));
//     if (bytes_sent != sizeof(uint32_t)) { perror("Failed to send operation code"); return; }

//     // 再发结构体
//     bytes_sent = write(sock, &contribute_req, sizeof(struct contribute_data));
//     if (bytes_sent != sizeof(struct contribute_data)) { perror("Failed to send contribute_data"); return; }

//     // 发送完成时间
//     clock_gettime(CLOCK_MONOTONIC, &ts_after_send);

//     printf("✓ Sent contribute_data request\n");

//     struct contribute_block contribute_resp;
//     ssize_t bytes_received = read(sock, &contribute_resp, sizeof(struct contribute_block));
//     if (bytes_received != sizeof(struct contribute_block)) { perror("Failed to receive contribute_block"); return; }

//     // 结束时间（收到响应后）
//     clock_gettime(CLOCK_MONOTONIC, &ts_end);

//     long long send_ns = (ts_after_send.tv_sec - ts_start.tv_sec) * 1000000000LL +
//                         (ts_after_send.tv_nsec - ts_start.tv_nsec);
//     long long total_ns = (ts_end.tv_sec - ts_start.tv_sec) * 1000000000LL +
//                          (ts_end.tv_nsec - ts_start.tv_nsec);

//     printf("✓ Received contribute_block response\n");
//     printf("Total round-trip time: %.3f ms (send: %.3f ms, wait+recv: %.3f ms)\n",
//            total_ns / 1e6,
//            send_ns / 1e6,
//            (total_ns - send_ns) / 1e6);

//     show_contribute_block(&contribute_resp);
// }

// int main(int argc, char *argv[]) {
//     if (argc != 2) {
//         printf("Usage: %s <server_ip>\n", argv[0]);
//         printf("Example: %s 127.0.0.1\n", argv[0]);
//         return 1;
//     }

//     char *server_ip = argv[1];  // 修复：使用一致的变量名
//     int port = 9100;
//     int sock = 0;
//     struct sockaddr_in serv_addr;
    
//     printf("=== Multi-Operation Test Client ===\n");
//     printf("Connecting to server: %s:%d\n", server_ip, port);
    
//     // 创建socket
//     if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
//         perror("Socket creation error");
//         return -1;
//     }
    
//     serv_addr.sin_family = AF_INET;
//     serv_addr.sin_port = htons(port);
    
//     // 转换IP地址
//     if (inet_pton(AF_INET, server_ip, &serv_addr.sin_addr) <= 0) {
//         perror("Invalid address/Address not supported");
//         close(sock);  // 修复：添加错误处理
//         return -1;
//     }
    
//     // 连接到服务器
//     if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
//         perror("Connection failed");
//         close(sock);  // 修复：添加错误处理
//         return -1;
//     }
    
//     printf("✓ Connected to server %s:%d\n", server_ip, port);
    
//     // 测试所有操作
//     test_contribute_data(sock);
    
    
//     printf("\n=== All tests completed ===\n");
    
//     close(sock);
//     return 0;
// }