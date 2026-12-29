#define SIZE 63356
#define RANGE 256

#include <string.h>
#include <stdio.h>

int main(void) {
	signed char a[SIZE];
	unsigned short p;

	memset(a, 0, SIZE);
	p = 0;

	/* start of translation */

	p++;
	a[p]++;
	while (a[p]) {
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 2;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 10;
			a[p] = 0;
			p += 9;
			a[p-9] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 7;
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 5;
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 8;
			a[p] = 0;
			p += 7;
			a[p-7] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 6;
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 4;
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 12;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 9;
			a[p+9] += a[p];
			a[p+10] += a[p];
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 11;
			a[p] = 0;
			p += 10;
			a[p-10] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 10;
			a[p+10] += a[p];
			a[p+11] += a[p];
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			p -= 11;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 11;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 9;
			a[p] = 0;
			p += 8;
			a[p-8] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 8;
			a[p+8] += a[p];
			a[p+9] += a[p];
			a[p] = 0;
			p += 9;
			a[p-9] += a[p];
			a[p] = 0;
			p -= 6;
			a[p+6] += a[p];
			a[p+7] += a[p];
			a[p] = 0;
			p += 7;
			a[p-7] += a[p];
			a[p] = 2;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 4;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 4;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 8;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 7;
			a[p+7] += a[p];
			a[p+8] += a[p];
			a[p] = 0;
			p += 8;
			a[p-8] += a[p];
			a[p] = 16;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 5;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 32;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 3;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 64;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 8;
			a[p+8] += a[p];
			a[p+9] += a[p];
			a[p] = 0;
			p += 9;
			a[p-9] += a[p];
			a[p] = 128;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 9;
			a[p] = 0;
			p += 8;
			a[p-8] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 3;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 100;
			p--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+2] += a[p];
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				a[p-3] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p--;
					a[p]++;
					p -= 2;
					a[p] = 0;
					p += 3;
					a[p]--;
				}
				p -= 3;
			}
			p++;
			a[p] = 0;
			p++;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] += 4;
			p++;
			a[p] += 5;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 4;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 100;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 48;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			putchar(a[p]);
			p++;
			a[p] += 6;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 5;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 6;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 6;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 10;
			p--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+2] += a[p];
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				a[p-3] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p--;
					a[p]++;
					p -= 2;
					a[p] = 0;
					p += 3;
					a[p]--;
				}
				p -= 3;
			}
			p++;
			a[p] = 0;
			p++;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] += 7;
			p++;
			a[p] += 8;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 7;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 10;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 10;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 48;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			putchar(a[p]);
			p++;
			a[p] += 9;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 8;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 9;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 9;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 10;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 48;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			putchar(a[p]);
			p--;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 10;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 89;
			p++;
			a[p] += 111;
			p++;
			a[p] += 117;
			p++;
			a[p] += 32;
			p++;
			a[p] += 103;
			p++;
			a[p] += 111;
			p++;
			a[p] += 116;
			p++;
			a[p] += 32;
			p++;
			a[p] += 105;
			p++;
			a[p] += 116;
			p++;
			a[p] += 33;
			p++;
			a[p] += 10;
			p -= 11;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p -= 11;
			a[p] = 0;
			p += 11;
			a[p-11] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 11;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 12;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 13;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 48;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				a[p]--;
				p--;
				while (a[p]) {
					p += 2;
					a[p]++;
					p -= 2;
					a[p+2] -= a[p];
					a[p] = 0;
				}
				p += 2;
				a[p-2] -= a[p];
				a[p] = 0;
				p--;
			}
			p++;
			a[p]++;
			p--;
			a[p]++;
			p++;
			while (a[p]) {
				a[p]--;
				p -= 2;
				a[p+2] -= a[p];
				a[p] = 0;
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p++;
			}
			p -= 2;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 14;
			p++;
			a[p] += 15;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 14;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 57;
			while (a[p]) {
				a[p]--;
				p--;
				while (a[p]) {
					p += 2;
					a[p]++;
					p -= 2;
					a[p+2] -= a[p];
					a[p] = 0;
				}
				p += 2;
				a[p-2] -= a[p];
				a[p] = 0;
				p--;
			}
			p++;
			a[p]++;
			p--;
			a[p]++;
			p++;
			while (a[p]) {
				a[p]--;
				p -= 2;
				a[p+2] -= a[p];
				a[p] = 0;
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p++;
			}
			p--;
			a[p] += 18;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 15;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 16;
			p++;
			a[p] += 17;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 16;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 18;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 17;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 18;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 18;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 19;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p += 2;
			a[p] = getchar();
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 4;
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p++;
			a[p] += 20;
			p++;
			a[p] += 13;
			p -= 4;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 20;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 21;
			p++;
			a[p] += 23;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 21;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 10;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p -= 3;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 48;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = getchar();
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 4;
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 22;
			p++;
			a[p] += 13;
			p -= 4;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 22;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 21;
			p++;
			a[p] += 23;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 23;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 24;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 83;
			p++;
			a[p] += 111;
			p++;
			a[p] += 114;
			p++;
			a[p] += 114;
			p++;
			a[p] += 121;
			p++;
			a[p] += 46;
			p++;
			a[p] += 46;
			p++;
			a[p] += 46;
			p++;
			a[p] += 10;
			p -= 8;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p -= 8;
			a[p] = 0;
			p += 8;
			a[p-8] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 25;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 26;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 47;
			p++;
			a[p] += 2;
			p -= 2;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 32;
			p -= 4;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 97;
			p--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+2] += a[p];
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				a[p-3] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p--;
					a[p]++;
					p -= 2;
					a[p] = 0;
					p += 3;
					a[p]--;
				}
				p -= 3;
			}
			p++;
			a[p] = 0;
			p++;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 27;
			p++;
			a[p] += 28;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 27;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 6;
			a[p+6] += a[p];
			a[p+7] += a[p];
			a[p] = 0;
			p += 7;
			a[p-7] += a[p];
			a[p] = 122;
			while (a[p]) {
				a[p]--;
				p--;
				while (a[p]) {
					p += 2;
					a[p]++;
					p -= 2;
					a[p+2] -= a[p];
					a[p] = 0;
				}
				p += 2;
				a[p-2] -= a[p];
				a[p] = 0;
				p--;
			}
			p++;
			a[p]++;
			p--;
			a[p]++;
			p++;
			while (a[p]) {
				a[p]--;
				p -= 2;
				a[p+2] -= a[p];
				a[p] = 0;
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p++;
			}
			p--;
			a[p] += 31;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 28;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 29;
			p++;
			a[p] += 30;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 29;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 31;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 30;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 31;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 31;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 32;
			p++;
			a[p] += 33;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 32;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 46;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 33;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 34;
			p++;
			a[p] += 45;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 34;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 6;
			a[p+6] += a[p];
			a[p+7] += a[p];
			a[p] = 0;
			p += 7;
			a[p-7] += a[p];
			a[p] = 65;
			p--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+2] += a[p];
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				a[p-3] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p--;
					a[p]++;
					p -= 2;
					a[p] = 0;
					p += 3;
					a[p]--;
				}
				p -= 3;
			}
			p++;
			a[p] = 0;
			p++;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 35;
			p++;
			a[p] += 36;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 35;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 7;
			a[p+7] += a[p];
			a[p+8] += a[p];
			a[p] = 0;
			p += 8;
			a[p-8] += a[p];
			a[p] = 90;
			while (a[p]) {
				a[p]--;
				p--;
				while (a[p]) {
					p += 2;
					a[p]++;
					p -= 2;
					a[p+2] -= a[p];
					a[p] = 0;
				}
				p += 2;
				a[p-2] -= a[p];
				a[p] = 0;
				p--;
			}
			p++;
			a[p]++;
			p--;
			a[p]++;
			p++;
			while (a[p]) {
				a[p]--;
				p -= 2;
				a[p+2] -= a[p];
				a[p] = 0;
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p++;
			}
			p--;
			a[p] += 39;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 36;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 37;
			p++;
			a[p] += 38;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 37;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 39;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 38;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 39;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 39;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 40;
			p++;
			a[p] += 41;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 40;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 44;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 41;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 42;
			p++;
			a[p] += 43;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 42;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 44;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 43;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 44;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 44;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 46;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 45;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 46;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 46;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p -= 3;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 0;
			p -= 4;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 47;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 48;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] = getchar();
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 100;
			p++;
			a[p] += 2;
			p++;
			a[p] += 5;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 1;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 49;
			p++;
			a[p] += 60;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 49;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 2;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 0;
			p -= 4;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 9;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 50;
			p++;
			a[p] += 56;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 50;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 3;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 2;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 51;
			p++;
			a[p] += 52;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 51;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 4;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 255;
			a[p+1] += a[p];
			a[p] = -1;
			p++;
			while (a[p]) {
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p] -= 3;
					while (a[p]) {
						p++;
						a[p]--;
						p--;
						a[p+1] -= a[p];
						a[p] = 0;
					}
				}
				p++;
				while (a[p]) {
					a[p]++;
					p--;
					a[p]++;
					p++;
					while (a[p]) {
						a[p]++;
						a[p+1] -= a[p];
						a[p] = 0;
					}
					p++;
					a[p-1] -= a[p];
					a[p] = 0;
					p--;
				}
				p -= 2;
				a[p]++;
				p++;
			}
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 55;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 52;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 53;
			p++;
			a[p] += 54;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 53;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 55;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 54;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 55;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 55;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 59;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 56;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 57;
			p++;
			a[p] += 58;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 57;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 59;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 58;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 59;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 59;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 63;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 60;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 61;
			p++;
			a[p] += 62;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 61;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 63;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 62;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 63;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 63;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 64;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 16;
			p--;
			while (a[p]) {
				a[p]--;
				p += 2;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p+1] += a[p];
					a[p] = 0;
				}
				p--;
			}
			a[p]--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p+1] += a[p];
				a[p] = 0;
				p--;
			}
			p += 2;
			while (a[p]) {
				p -= 2;
				a[p]++;
				p += 2;
				a[p] = 0;
			}
			p -= 2;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 65;
			p++;
			a[p] += 66;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 65;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 3;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 0;
			p -= 4;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p -= 5;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 0;
			p -= 2;
			while (a[p]) {
				a[p]--;
				p += 2;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p+1] += a[p];
					a[p] = 0;
				}
				p--;
			}
			a[p]--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p+1] += a[p];
				a[p] = 0;
				p--;
			}
			p += 2;
			while (a[p]) {
				p -= 2;
				a[p]++;
				p += 2;
				a[p] = 0;
			}
			p--;
			a[p] += 69;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 66;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 67;
			p++;
			a[p] += 68;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 67;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 69;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 68;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 69;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 69;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 70;
			p++;
			a[p] += 76;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 70;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 1;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 16;
			p--;
			while (a[p]) {
				a[p]--;
				p += 2;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p+1] += a[p];
					a[p] = 0;
				}
				p--;
			}
			a[p]--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p+1] += a[p];
				a[p] = 0;
				p--;
			}
			p += 2;
			while (a[p]) {
				p -= 2;
				a[p]++;
				p += 2;
				a[p] = 0;
			}
			p -= 2;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 71;
			p++;
			a[p] += 72;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 71;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 3;
			a[p+3] += a[p];
			a[p+4] += a[p];
			a[p] = 0;
			p += 4;
			a[p-4] += a[p];
			a[p] = 0;
			p -= 4;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p -= 5;
			a[p+5] += a[p];
			a[p+6] += a[p];
			a[p] = 0;
			p += 6;
			a[p-6] += a[p];
			a[p] = 0;
			p -= 2;
			while (a[p]) {
				a[p]--;
				p += 2;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p+1] += a[p];
					a[p] = 0;
				}
				p--;
			}
			a[p]--;
			while (a[p]) {
				a[p]--;
				p++;
				a[p+1] += a[p];
				a[p] = 0;
				p--;
			}
			p += 2;
			while (a[p]) {
				p -= 2;
				a[p]++;
				p += 2;
				a[p] = 0;
			}
			p--;
			a[p] += 75;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 72;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 73;
			p++;
			a[p] += 74;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 73;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 75;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 74;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 75;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 75;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 70;
			p++;
			a[p] += 76;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 76;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 77;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 101;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 78;
			p++;
			a[p] += 167;
			p++;
			a[p] += 66;
			p++;
			a[p] += 70;
			p++;
			a[p] += 95;
			p -= 3;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p -= 5;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 78;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 79;
			p++;
			a[p] += 163;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 79;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 80;
			p++;
			a[p] += 48;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 80;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 81;
			p++;
			a[p] += 159;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 81;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 5;
			p++;
			a[p] += 230;
			p++;
			a[p] += 10;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 82;
			p++;
			a[p] += 155;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 82;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 95;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 83;
			p++;
			a[p] += 151;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 83;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 87;
			p++;
			a[p] += 167;
			p++;
			a[p] += 84;
			p++;
			a[p] += 26;
			p++;
			a[p] += 77;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 84;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 85;
			p++;
			a[p] += 26;
			p++;
			a[p] += 89;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 85;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 86;
			p++;
			a[p] += 26;
			p++;
			a[p] += 95;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 86;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 4;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p -= 5;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 87;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 88;
			p++;
			a[p] += 147;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 88;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 2;
			p++;
			a[p] += 3;
			p--;
			a[p+2] += a[p];
			a[p] = 1;
			p++;
			while (a[p]) {
				a[p]--;
				p--;
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				while (a[p]) {
					a[p]--;
					p--;
					a[p-2] += a[p];
					a[p+2] += a[p];
					a[p] = 0;
					p += 2;
					a[p-2] += a[p];
					a[p] = 0;
					p--;
				}
				p -= 2;
			}
			p++;
			a[p] = 0;
			p--;
			a[p] += 13;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 89;
			p++;
			a[p] += 143;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 89;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 7;
			a[p+8] += a[p];
			a[p+9] += a[p];
			a[p] = 0;
			p += 9;
			a[p-9] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 90;
			p++;
			a[p] += 139;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 90;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 97;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 91;
			p++;
			a[p] += 135;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 91;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 2;
			p++;
			a[p] += 3;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 19;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 92;
			p++;
			a[p] += 131;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 92;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 10;
			a[p+11] += a[p];
			a[p+12] += a[p];
			a[p] = 0;
			p += 12;
			a[p-12] += a[p];
			a[p] = 0;
			p -= 12;
			a[p+12] += a[p];
			a[p+13] += a[p];
			a[p] = 0;
			p += 13;
			a[p-13] += a[p];
			a[p] = 7;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 4;
			while (a[p]) {
				a[p]--;
				p++;
				a[p]--;
				a[p+4] += a[p];
				a[p] = 0;
				p += 4;
				a[p-1] += a[p];
				a[p-4] += a[p];
				a[p] = 1;
				p--;
				while (a[p]) {
					a[p]--;
					p++;
					a[p]--;
					p--;
					a[p] = 0;
				}
				p++;
				a[p-1] += a[p];
				a[p] = 0;
				p--;
				while (a[p]) {
					a[p]--;
					p -= 2;
					a[p]++;
					p++;
					a[p+1] += a[p];
					a[p] = 0;
					p++;
					a[p-1] += a[p];
					a[p-3] += a[p];
					a[p] = 0;
				}
				p -= 4;
			}
			p++;
			a[p+2] -= a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p-1] += a[p];
			a[p] = 1;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 93;
			p++;
			a[p] += 127;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 93;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 5;
			p++;
			a[p] += 19;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 94;
			p++;
			a[p] += 123;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 94;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 10;
			p++;
			a[p] += 2;
			p--;
			a[p+2] += a[p];
			a[p] = 1;
			p++;
			while (a[p]) {
				a[p]--;
				p--;
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				while (a[p]) {
					a[p]--;
					p--;
					a[p-2] += a[p];
					a[p+2] += a[p];
					a[p] = 0;
					p += 2;
					a[p-2] += a[p];
					a[p] = 0;
					p--;
				}
				p -= 2;
			}
			p++;
			a[p] = 0;
			p--;
			a[p] += 95;
			p++;
			a[p] += 64;
			p++;
			a[p] += 9;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 95;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 96;
			p++;
			a[p] += 119;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 96;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 97;
			p++;
			a[p] += 12;
			p++;
			a[p] += 2;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 97;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 98;
			p++;
			a[p] += 12;
			p++;
			a[p] += 5;
			p--;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 98;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 1;
			a[p-1] -= a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 99;
			p++;
			a[p] += 115;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 99;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 14;
			a[p+15] += a[p];
			a[p+16] += a[p];
			a[p] = 0;
			p += 16;
			a[p-16] += a[p];
			a[p] = 14;
			a[p+1] += a[p];
			a[p] = -1;
			p++;
			while (a[p]) {
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p] -= 3;
					while (a[p]) {
						p++;
						a[p]--;
						p--;
						a[p+1] -= a[p];
						a[p] = 0;
					}
				}
				p++;
				while (a[p]) {
					a[p]++;
					p--;
					a[p]++;
					p++;
					while (a[p]) {
						a[p]++;
						a[p+1] -= a[p];
						a[p] = 0;
					}
					p++;
					a[p-1] -= a[p];
					a[p] = 0;
					p--;
				}
				p -= 2;
				a[p]++;
				p++;
			}
			p--;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 100;
			p++;
			a[p] += 111;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 100;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 15;
			a[p+16] += a[p];
			a[p+17] += a[p];
			a[p] = 0;
			p += 17;
			a[p-17] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 101;
			p++;
			a[p] += 107;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 101;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 5;
			p++;
			a[p] += 3;
			p--;
			a[p+2] += a[p];
			a[p] = 1;
			p++;
			while (a[p]) {
				a[p]--;
				p--;
				a[p+3] += a[p];
				a[p] = 0;
				p += 3;
				while (a[p]) {
					a[p]--;
					p--;
					a[p-2] += a[p];
					a[p+2] += a[p];
					a[p] = 0;
					p += 2;
					a[p-2] += a[p];
					a[p] = 0;
					p--;
				}
				p -= 2;
			}
			p++;
			a[p] = 0;
			p -= 2;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 102;
			p++;
			a[p] += 103;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 102;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 106;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 103;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 104;
			p++;
			a[p] += 105;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 104;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 106;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 105;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 106;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 106;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 110;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 107;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 108;
			p++;
			a[p] += 109;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 108;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 110;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 109;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 110;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 110;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 114;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 111;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 112;
			p++;
			a[p] += 113;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 112;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 114;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 113;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 114;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 114;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 118;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 115;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 116;
			p++;
			a[p] += 117;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 116;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 118;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 117;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 118;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 118;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 122;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 119;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 120;
			p++;
			a[p] += 121;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 120;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 122;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 121;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 122;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 122;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 126;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 123;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 124;
			p++;
			a[p] += 125;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 124;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 126;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 125;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 126;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 126;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 130;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 127;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 128;
			p++;
			a[p] += 129;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 128;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 130;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 129;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 130;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 130;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 134;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 131;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 132;
			p++;
			a[p] += 133;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 132;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 134;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 133;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 134;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 134;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 138;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 135;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 136;
			p++;
			a[p] += 137;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 136;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 138;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 137;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 138;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 138;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 142;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 139;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 140;
			p++;
			a[p] += 141;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 140;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 142;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 141;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 142;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 142;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 146;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 143;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 144;
			p++;
			a[p] += 145;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 144;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 146;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 145;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 146;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 146;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 150;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 147;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 148;
			p++;
			a[p] += 149;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 148;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 150;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 149;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 150;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 150;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 154;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 151;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 152;
			p++;
			a[p] += 153;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 152;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 154;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 153;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 154;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 154;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 158;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 155;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 156;
			p++;
			a[p] += 157;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 156;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 158;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 157;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 158;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 158;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 162;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 159;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 160;
			p++;
			a[p] += 161;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 160;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 162;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 161;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 162;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 162;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 166;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 163;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 164;
			p++;
			a[p] += 165;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 164;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 166;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 165;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 166;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 166;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 167;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 3;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 168;
			p++;
			a[p] += 174;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 168;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 3;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 169;
			p++;
			a[p] += 170;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 169;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p -= 3;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 173;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 170;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 171;
			p++;
			a[p] += 172;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 171;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 173;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 172;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 173;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 173;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 177;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 174;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 175;
			p++;
			a[p] += 176;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 175;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 177;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 176;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 177;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 177;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 1;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 87;
			p++;
			a[p] += 104;
			p++;
			a[p] += 97;
			p++;
			a[p] += 116;
			p++;
			a[p] += 39;
			p++;
			a[p] += 115;
			p++;
			a[p] += 32;
			p++;
			a[p] += 116;
			p++;
			a[p] += 104;
			p++;
			a[p] += 101;
			p++;
			a[p] += 32;
			p++;
			a[p] += 102;
			p++;
			a[p] += 108;
			p++;
			a[p] += 97;
			p++;
			a[p] += 103;
			p++;
			a[p] += 63;
			p++;
			a[p] += 58;
			p++;
			a[p] += 32;
			p -= 17;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p++;
			putchar(a[p]);
			p -= 17;
			a[p] = 0;
			p += 17;
			a[p-17] += a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 0;
			p--;
			a[p] = 178;
			p++;
			a[p] += 167;
			p++;
			a[p] += 65;
			p++;
			a[p] += 2;
			a[p-1] += a[p];
			a[p] = 2;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 3;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 7;
			p--;
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			while (a[p]) {
				a[p]--;
				p--;
				a[p-1] += a[p];
				a[p+2] += a[p];
				a[p] = 0;
				p += 2;
				a[p-2] += a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p] = 70;
			p -= 3;
			a[p+4] += a[p];
			a[p+5] += a[p];
			a[p] = 0;
			p += 5;
			a[p-5] += a[p];
			a[p] = 0;
			p -= 5;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 178;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 179;
			p++;
			a[p] += 180;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 179;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 188;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 180;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 181;
			p++;
			a[p] += 187;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 181;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = getchar();
			p++;
			a[p] += 247;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] -= 3;
				while (a[p]) {
					p++;
					a[p]--;
					p--;
					a[p+1] -= a[p];
					a[p] = 0;
				}
			}
			p++;
			while (a[p]) {
				a[p]++;
				p--;
				a[p]++;
				p++;
				while (a[p]) {
					a[p]++;
					a[p+1] -= a[p];
					a[p] = 0;
				}
				p++;
				a[p-1] -= a[p];
				a[p] = 0;
				p--;
			}
			p--;
			a[p-1] -= a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 1;
			p--;
			while (a[p]) {
				p++;
				a[p]--;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p--;
			while (a[p]) {
				p++;
				a[p]++;
				p--;
				a[p] = 0;
			}
			p++;
			a[p-1] += a[p];
			a[p] = 182;
			p++;
			a[p] += 183;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 182;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 186;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 183;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 1;
			p++;
			a[p] += 184;
			p++;
			a[p] += 185;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 184;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 186;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 185;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 186;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 186;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 188;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 187;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 188;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 188;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 189;
			p++;
			a[p] += 191;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 189;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 190;
			p++;
			a[p] += 24;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 190;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 192;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 191;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 192;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 192;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 193;
			p++;
			a[p] += 77;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 193;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 194;
			p++;
			a[p] += 196;
			a[p-1] -= a[p];
			a[p+1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] -= a[p];
			a[p] = 0;
			p -= 3;
			while (a[p]) {
				p++;
				a[p+1] -= a[p];
				a[p] = 0;
				p--;
				a[p] = 0;
			}
			p += 2;
			a[p-2] -= a[p];
			a[p] = 0;
			p--;
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 194;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 195;
			p++;
			a[p] += 10;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 195;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 197;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 196;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p++;
			a[p] += 197;
			p++;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 197;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p--;
			a[p] = 198;
			p++;
			a[p] += 24;
			a[p+1] += a[p];
			a[p+2] += a[p];
			a[p] = 0;
			p += 2;
			a[p-2] += a[p];
			a[p] = 0;
			p -= 2;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
		a[p+1] += a[p];
		a[p+2] += a[p];
		a[p] = 0;
		p += 2;
		a[p-2] += a[p];
		a[p] = 198;
		a[p-1] -= a[p];
		a[p] = 1;
		p--;
		while (a[p]) {
			p++;
			a[p]--;
			p--;
			a[p] = 0;
		}
		p++;
		a[p-1] += a[p];
		a[p] = 0;
		p--;
		while (a[p]) {
			a[p]--;
			p--;
			a[p] = 0;
			p -= 2;
			a[p+2] += a[p];
			a[p+3] += a[p];
			a[p] = 0;
			p += 3;
			a[p-3] += a[p];
			a[p] = 0;
			p -= 3;
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
			p++;
			a[p-1] += a[p];
			a[p] = 0;
		}
		p--;
	}

	/* end of translation */

	return(0);
}