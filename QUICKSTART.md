# QUICKSTART (RU)

Краткая инструкция по быстрому запуску RC5 CLI Utility в Windows.

## 1) Требования

- Windows
- GCC (MinGW/TDM-GCC или другой компилятор с поддержкой C99)
- Опционально: `make`

## 2) Сборка

Откройте терминал в корне проекта и используйте **один** из вариантов:

### Вариант A (рекомендуется)

```batch
build.bat
```

### Вариант B (через Makefile)

```batch
make
```

### Вариант C (прямая компиляция)

```batch
gcc -Wall -Wextra -O2 -std=c99 -o rc5.exe rc5_cli.c
```

После успешной сборки появится файл `rc5.exe`.

## 3) Быстрая проверка

```batch
echo This is a test file > test.txt
rc5.exe encrypt test.txt encrypted.bin MyTestKey123
rc5.exe decrypt encrypted.bin decrypted.txt MyTestKey123
fc test.txt decrypted.txt
```

Если `test.txt` и `decrypted.txt` совпадают, утилита работает корректно.

## 4) Базовое использование

Синтаксис:

```text
rc5.exe <команда> <входной_файл> <выходной_файл> <ключ>
```

Команды:
- `encrypt` или `e` - шифрование
- `decrypt` или `d` - дешифрование

Примеры:

```batch
rc5.exe encrypt plaintext.txt ciphertext.bin MySecretKey123
rc5.exe decrypt ciphertext.bin plaintext_decrypted.txt MySecretKey123
```

Ключ может быть:
- строкой (например, `MySecretKey123`)
- именем файла с ключом (до 255 байт), если такой файл существует

## 5) Если что-то не работает

- Проверьте, что `gcc` доступен в `PATH`
- Убедитесь, что входной файл существует
- Проверьте, что ключ не пустой и не длиннее 255 байт

---

Важно: проект предназначен для образовательных задач. Для production-сценариев используйте современные проверенные библиотеки и алгоритмы.
