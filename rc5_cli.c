/*
 * RC5 CLI Utility
 * Based on Bruce Schneier's "Applied Cryptography" RC5 implementation
 * 
 * Консольная утилита для шифрования/дешифрования файлов с помощью алгоритма RC5
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define ROTL(x,s) ((x)<<(s) | (x)>>(32-(s)))
#define ROTR(x,s) ((x)>>(s) | (x)<<(32-(s)))

#define ROUNDS 12
#define KR (2*(ROUNDS+1))

#define P32 0xB7E15163
#define Q32 0x9E3779B9

typedef unsigned long word32;

/* Функция расширения ключа для RC5 */
void RC5key(unsigned char *K, int b, word32 *L, word32 *S)
{
    word32 i, j, k, u = 4, A, B;
    int c;
    int idx;
    
    c = (b + 3) / 4;
    
    for (idx = b - 1, L[c - 1] = 0; idx >= 0; idx--)
        L[idx / u] = (L[idx / u] << 8) + K[idx];
    
    S[0] = P32;
    for (i = 1; i < KR; i++)
        S[i] = S[i - 1] + Q32;
    
    for (A = B = i = j = k = 0; k < 3 * ((c > KR) ? c : KR); k++, i = (i + 1) % KR, j = (j + 1) % c)
    {
        A = S[i] = ROTL(S[i] + (A + B), 3);
        B = L[j] = ROTL(L[j] + (A + B), (A + B));
    }
}

/* Функция шифрования одного блока */
void RC5encrypt(word32 const in[2], word32 out[2], word32 key[KR])
{
    register word32 a, b;
    int i;

    a = in[0];
    b = in[1];

    a += key[0];
    b += key[1];

    for (i = 0; i < ROUNDS; i++) {
        a ^= b;
        a = ROTL(a, b & 31) + key[2 * i + 2];

        b ^= a;
        b = ROTL(b, a & 31);
        b += key[2 * i + 3];
    }

    out[0] = a;
    out[1] = b;
}

/* Функция дешифрования одного блока */
void RC5decrypt(word32 const in[2], word32 out[2], word32 key[KR])
{
    register word32 a, b;
    int i;

    a = in[0];
    b = in[1];

    key += KR;

    for (i = 0; i < ROUNDS; i++) {
        b -= *--key;
        b = ROTR(b, a & 31) ^ a;

        a -= *--key;
        a = ROTR(a, b & 31) ^ b;
    }

    b -= *--key;
    a -= *--key;

    out[0] = a;
    out[1] = b;
}

/* Чтение ключа из файла или строки */
int read_key(const char *key_source, unsigned char **key, int *key_len)
{
    FILE *f;
    long file_size;

    f = fopen(key_source, "rb");
    if (f != NULL) {
        /* Читаем ключ из файла */
        fseek(f, 0, SEEK_END);
        file_size = ftell(f);
        fseek(f, 0, SEEK_SET);
        
        *key_len = (int)file_size;
        if (*key_len <= 0 || *key_len > 255) {
            fclose(f);
            return 0;
        }
        
        *key = (unsigned char *)malloc(*key_len);
        if (*key == NULL) {
            fclose(f);
            return 0;
        }
        
        fread(*key, 1, *key_len, f);
        fclose(f);
        return 1;
    } else {
        /* Используем строку как ключ */
        *key_len = (int)strlen(key_source);
        if (*key_len <= 0 || *key_len > 255) {
            return 0;
        }
        
        *key = (unsigned char *)malloc(*key_len);
        if (*key == NULL) {
            return 0;
        }
        
        memcpy(*key, key_source, *key_len);
        return 1;
    }
}

/* Шифрование файла */
int encrypt_file(const char *input_file, const char *output_file, unsigned char *user_key, int key_len)
{
    FILE *in_f, *out_f;
    word32 L[64], S[KR];
    word32 block_in[2], block_out[2];
    unsigned char buffer[8];
    size_t bytes_read;
    int padding;

    /* Расширение ключа */
    RC5key(user_key, key_len, L, S);

    /* Открытие файлов */
    in_f = fopen(input_file, "rb");
    if (in_f == NULL) {
        fprintf(stderr, "Ошибка: Не удалось открыть входной файл '%s'\n", input_file);
        return 0;
    }

    out_f = fopen(output_file, "wb");
    if (out_f == NULL) {
        fclose(in_f);
        fprintf(stderr, "Ошибка: Не удалось создать выходной файл '%s'\n", output_file);
        return 0;
    }

    /* Читаем и шифруем блоки по 8 байт */
    bytes_read = 0;
    while ((bytes_read = fread(buffer, 1, 8, in_f)) > 0) {
        /* Дополняем последний блок, если необходимо */
        if (bytes_read < 8) {
            padding = 8 - (int)bytes_read;
            memset(buffer + bytes_read, padding, padding);
        }

        /* Преобразуем байты в слова */
        block_in[0] = (word32)buffer[0] | ((word32)buffer[1] << 8) |
                      ((word32)buffer[2] << 16) | ((word32)buffer[3] << 24);
        block_in[1] = (word32)buffer[4] | ((word32)buffer[5] << 8) |
                      ((word32)buffer[6] << 16) | ((word32)buffer[7] << 24);

        /* Шифруем блок */
        RC5encrypt(block_in, block_out, S);

        /* Записываем зашифрованный блок */
        buffer[0] = (unsigned char)(block_out[0] & 0xFF);
        buffer[1] = (unsigned char)((block_out[0] >> 8) & 0xFF);
        buffer[2] = (unsigned char)((block_out[0] >> 16) & 0xFF);
        buffer[3] = (unsigned char)((block_out[0] >> 24) & 0xFF);
        buffer[4] = (unsigned char)(block_out[1] & 0xFF);
        buffer[5] = (unsigned char)((block_out[1] >> 8) & 0xFF);
        buffer[6] = (unsigned char)((block_out[1] >> 16) & 0xFF);
        buffer[7] = (unsigned char)((block_out[1] >> 24) & 0xFF);

        fwrite(buffer, 1, 8, out_f);
    }
    
    /* Если файл был пустым или заканчивается на границе блока, 
       добавляем дополнительный блок padding */
    if (bytes_read == 0 || (bytes_read == 8 && feof(in_f))) {
        padding = 8;
        memset(buffer, padding, 8);
        block_in[0] = (word32)buffer[0] | ((word32)buffer[1] << 8) |
                      ((word32)buffer[2] << 16) | ((word32)buffer[3] << 24);
        block_in[1] = (word32)buffer[4] | ((word32)buffer[5] << 8) |
                      ((word32)buffer[6] << 16) | ((word32)buffer[7] << 24);
        RC5encrypt(block_in, block_out, S);
        buffer[0] = (unsigned char)(block_out[0] & 0xFF);
        buffer[1] = (unsigned char)((block_out[0] >> 8) & 0xFF);
        buffer[2] = (unsigned char)((block_out[0] >> 16) & 0xFF);
        buffer[3] = (unsigned char)((block_out[0] >> 24) & 0xFF);
        buffer[4] = (unsigned char)(block_out[1] & 0xFF);
        buffer[5] = (unsigned char)((block_out[1] >> 8) & 0xFF);
        buffer[6] = (unsigned char)((block_out[1] >> 16) & 0xFF);
        buffer[7] = (unsigned char)((block_out[1] >> 24) & 0xFF);
        fwrite(buffer, 1, 8, out_f);
    }

    fclose(in_f);
    fclose(out_f);
    return 1;
}

/* Дешифрование файла */
int decrypt_file(const char *input_file, const char *output_file, unsigned char *user_key, int key_len)
{
    FILE *in_f, *out_f;
    word32 L[64], S[KR];
    word32 block_in[2], block_out[2];
    unsigned char buffer[8];
    size_t bytes_read;
    int padding;
    long file_size;

    /* Расширение ключа */
    RC5key(user_key, key_len, L, S);

    /* Открытие файлов */
    in_f = fopen(input_file, "rb");
    if (in_f == NULL) {
        fprintf(stderr, "Ошибка: Не удалось открыть входной файл '%s'\n", input_file);
        return 0;
    }

    /* Определяем размер файла */
    fseek(in_f, 0, SEEK_END);
    file_size = ftell(in_f);
    fseek(in_f, 0, SEEK_SET);

    out_f = fopen(output_file, "wb");
    if (out_f == NULL) {
        fclose(in_f);
        fprintf(stderr, "Ошибка: Не удалось создать выходной файл '%s'\n", output_file);
        return 0;
    }

    /* Читаем и дешифруем блоки */
    while ((bytes_read = fread(buffer, 1, 8, in_f)) == 8) {
        /* Преобразуем байты в слова */
        block_in[0] = (word32)buffer[0] | ((word32)buffer[1] << 8) |
                      ((word32)buffer[2] << 16) | ((word32)buffer[3] << 24);
        block_in[1] = (word32)buffer[4] | ((word32)buffer[5] << 8) |
                      ((word32)buffer[6] << 16) | ((word32)buffer[7] << 24);

        /* Дешифруем блок */
        RC5decrypt(block_in, block_out, S);

        /* Записываем расшифрованный блок */
        buffer[0] = (unsigned char)(block_out[0] & 0xFF);
        buffer[1] = (unsigned char)((block_out[0] >> 8) & 0xFF);
        buffer[2] = (unsigned char)((block_out[0] >> 16) & 0xFF);
        buffer[3] = (unsigned char)((block_out[0] >> 24) & 0xFF);
        buffer[4] = (unsigned char)(block_out[1] & 0xFF);
        buffer[5] = (unsigned char)((block_out[1] >> 8) & 0xFF);
        buffer[6] = (unsigned char)((block_out[1] >> 16) & 0xFF);
        buffer[7] = (unsigned char)((block_out[1] >> 24) & 0xFF);

        /* Проверяем, последний ли это блок */
        long current_pos = ftell(in_f);
        if (current_pos >= file_size) {
            /* Читаем padding из последнего байта последнего блока */
            padding = (int)(buffer[7] & 0xFF);
            if (padding > 0 && padding <= 8) {
                /* Удаляем padding */
                fwrite(buffer, 1, (size_t)(8 - padding), out_f);
                break;
            } else {
                /* Нет padding или некорректный, записываем весь блок */
                fwrite(buffer, 1, 8, out_f);
            }
        } else {
            fwrite(buffer, 1, 8, out_f);
        }
    }

    if (bytes_read != 8 && bytes_read != 0) {
        fprintf(stderr, "Предупреждение: Входной файл имеет некорректный размер (не кратен 8 байтам)\n");
    }

    fclose(in_f);
    fclose(out_f);
    return 1;
}

/* Печать справки */
void print_usage(const char *program_name)
{
    fprintf(stderr, "Использование: %s <команда> <входной_файл> <выходной_файл> <ключ>\n\n", program_name);
    fprintf(stderr, "Команды:\n");
    fprintf(stderr, "  encrypt, e  - Зашифровать файл\n");
    fprintf(stderr, "  decrypt, d  - Расшифровать файл\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Параметры:\n");
    fprintf(stderr, "  <входной_файл>  - Путь к входному файлу\n");
    fprintf(stderr, "  <выходной_файл> - Путь к выходному файлу\n");
    fprintf(stderr, "  <ключ>          - Ключ (строка или путь к файлу с ключом, до 255 байт)\n");
    fprintf(stderr, "\n");
    fprintf(stderr, "Примеры:\n");
    fprintf(stderr, "  %s encrypt plaintext.txt ciphertext.bin MySecretKey123\n", program_name);
    fprintf(stderr, "  %s decrypt ciphertext.bin plaintext_decrypted.txt MySecretKey123\n", program_name);
    fprintf(stderr, "  %s e input.txt output.bin keyfile.key\n", program_name);
    fprintf(stderr, "\n");
    fprintf(stderr, "Примечание: Для корректной работы используется RC5 с 12 раундами.\n");
    fprintf(stderr, "            Размер блока: 8 байт (64 бита).\n");
}

int main(int argc, char *argv[])
{
    unsigned char *user_key = NULL;
    int key_len;
    int encrypt_mode = 0;

    /* Проверка аргументов */
    if (argc != 5) {
        print_usage(argv[0]);
        return 1;
    }

    /* Определение режима работы */
    if (strcmp(argv[1], "encrypt") == 0 || strcmp(argv[1], "e") == 0) {
        encrypt_mode = 1;
    } else if (strcmp(argv[1], "decrypt") == 0 || strcmp(argv[1], "d") == 0) {
        encrypt_mode = 0;
    } else {
        fprintf(stderr, "Ошибка: Неизвестная команда '%s'\n", argv[1]);
        print_usage(argv[0]);
        return 1;
    }

    /* Чтение ключа */
    if (!read_key(argv[4], &user_key, &key_len)) {
        fprintf(stderr, "Ошибка: Не удалось прочитать ключ\n");
        return 1;
    }

    if (key_len == 0) {
        fprintf(stderr, "Ошибка: Ключ не может быть пустым\n");
        free(user_key);
        return 1;
    }

    /* Выполнение операции */
    if (encrypt_mode) {
        printf("Шифрование файла '%s' в '%s'...\n", argv[2], argv[3]);
        if (encrypt_file(argv[2], argv[3], user_key, key_len)) {
            printf("Успешно зашифровано!\n");
        } else {
            free(user_key);
            return 1;
        }
    } else {
        printf("Дешифрование файла '%s' в '%s'...\n", argv[2], argv[3]);
        if (decrypt_file(argv[2], argv[3], user_key, key_len)) {
            printf("Успешно расшифровано!\n");
        } else {
            free(user_key);
            return 1;
        }
    }

    free(user_key);
    return 0;
}

