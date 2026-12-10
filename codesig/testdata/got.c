/* Calls to another module, built with and without a PLT. Rebuild with:
   F="-O2 -fno-stack-protector -fcf-protection=none -fPIC"
   gcc $F -c got.c -o got.o
   gcc $F -shared got.c -o got-plt.so && strip got-plt.so
   gcc $F -fno-plt -shared got.c -o got-noplt.so && strip got-noplt.so
   got.o calls f@plt; got-noplt.so calls *f@GOTPCREL(%rip) and jumps
   through the GOT for the tail call. */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

char *got_join(const char *a, const char *b) {
	size_t la = strlen(a), lb = strlen(b);
	char *out = malloc(la + lb + 2);
	if (!out)
		return NULL;
	memcpy(out, a, la);
	out[la] = '/';
	memcpy(out + la + 1, b, lb + 1);
	if (la > 100)
		puts("long");
	return out;
}

int got_tail(const char *s, int n) {
	if (!s || !*s)
		return -1;
	for (int i = 0; i < n; i++)
		if (s[i] == '\n')
			return i + 1;
	if (n > 3 && s[0] == '#')
		return n * 2 + 1;
	return puts(s);
}
