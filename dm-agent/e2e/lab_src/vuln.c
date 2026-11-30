/* OBJETIVO DE LABORATORIO (vulnerable a propósito). No usar fuera del lab.
 * Formato de entrada: [1 byte: longitud n][n bytes de carga]. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static void greet(void) {
    char greeting[64];
    strcpy(greeting, "hello");          /* uso de strcpy con constante: falso positivo */
    puts(greeting);
}

static int parse(const unsigned char *data, size_t len) {
    char buf[16];
    if (len < 2) return 0;
    size_t n = data[0];                  /* longitud controlada por el atacante */
    if (n > len - 1) n = len - 1;
    memcpy(buf, data + 1, n);            /* BUG real: n puede ser > sizeof(buf) */
    return buf[0] == 'A';
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    unsigned char data[4096];
    size_t len = fread(data, 1, sizeof data, f);
    fclose(f);
    greet();
    return parse(data, len);
}
