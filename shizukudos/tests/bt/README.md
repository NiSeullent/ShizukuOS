# Bluetooth host tests

No framework and no hardware: `sim.c` is a controller with a classic keyboard and a low energy mouse, with a pair of
headphones and their buttons, or with a phone that sends and receives files (`sim_phone.h`).

    cd shizukudos/tests/bt
    gcc -std=gnu11 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all \
        test_stack.c sim.c ../../win64/apps/bthsvc/bt_*.c -o /tmp/bt_test && /tmp/bt_test
    clang -std=gnu11 -g -O1 -fsanitize=fuzzer,address,undefined fuzz.c sim.c \
        ../../win64/apps/bthsvc/bt_*.c -o /tmp/bt_fuzz && /tmp/bt_fuzz -max_len=2048 -max_total_time=600

`-DFUZZ_STANDALONE` builds the fuzzer with its own loop (argument: iterations) where libFuzzer is missing.

The guest test (`../run_k64_bluetooth.py`) boots the kernel with the simulator as a USB adapter and checks the keyboard,
the headphones and file transfer with `btctl`, and pairing and file transfer from the Settings page
(`--device settings`; screenshots land beside its serial log).
