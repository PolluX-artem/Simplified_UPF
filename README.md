# Мини-UPF

Симулятор обработки IPv4-пакетов UL и DL. Для сборки нужны CMake 3.20+ и C++23 с поддержкой `std::expected`.

## Сборка, тесты и запуск из корня проекта

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
./build/upf_packet_handler
```

Без аргументов запускается демонстрация. Чтобы задать последовательность пакетов, передайте направление и путь к каждому бинарному файлу.

```sh
./build/upf_packet_handler ul examples/ul.bin dl examples/dl.bin
```
