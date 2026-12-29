// --- Function: .init_proc ---
__int64 (**init_proc())(void)
{
  __int64 (**result)(void); // rax

  result = &_gmon_start__;
  if ( &_gmon_start__ )
    return (__int64 (**)(void))_gmon_start__();
  return result;
}


// --- Function: sub_1020 ---
void sub_1020()
{
  JUMPOUT(0LL);
}


// --- Function: sub_1030 ---
void sub_1030()
{
  sub_1020();
}


// --- Function: sub_1040 ---
void sub_1040()
{
  sub_1020();
}


// --- Function: sub_1050 ---
void sub_1050()
{
  sub_1020();
}


// --- Function: sub_1060 ---
void sub_1060()
{
  sub_1020();
}


// --- Function: sub_1070 ---
void sub_1070()
{
  sub_1020();
}


// --- Function: sub_1080 ---
void sub_1080()
{
  sub_1020();
}


// --- Function: sub_1090 ---
void sub_1090()
{
  sub_1020();
}


// --- Function: sub_10A0 ---
void sub_10A0()
{
  sub_1020();
}


// --- Function: sub_10B0 ---
void sub_10B0()
{
  sub_1020();
}


// --- Function: sub_10C0 ---
void sub_10C0()
{
  sub_1020();
}


// --- Function: sub_10D0 ---
void sub_10D0()
{
  sub_1020();
}


// --- Function: sub_10E0 ---
void sub_10E0()
{
  sub_1020();
}


// --- Function: sub_10F0 ---
void sub_10F0()
{
  sub_1020();
}


// --- Function: sub_1100 ---
void sub_1100()
{
  sub_1020();
}


// --- Function: sub_1110 ---
void sub_1110()
{
  sub_1020();
}


// --- Function: sub_1120 ---
void sub_1120()
{
  sub_1020();
}


// --- Function: sub_1130 ---
void sub_1130()
{
  sub_1020();
}


// --- Function: sub_1140 ---
void sub_1140()
{
  sub_1020();
}


// --- Function: sub_1150 ---
void sub_1150()
{
  sub_1020();
}


// --- Function: __cxa_finalize ---
// attributes: thunk
int __fastcall _cxa_finalize(void *a1)
{
  return __cxa_finalize(a1);
}


// --- Function: .free ---
// attributes: thunk
void free(void *ptr)
{
  free(ptr);
}


// --- Function: .__errno_location ---
// attributes: thunk
int *__errno_location(void)
{
  return _errno_location();
}


// --- Function: .__isoc23_strtoull ---
// attributes: thunk
__int64 __isoc23_strtoull()
{
  return _isoc23_strtoull();
}


// --- Function: .puts ---
// attributes: thunk
int puts(const char *s)
{
  return puts(s);
}


// --- Function: .fclose ---
// attributes: thunk
int fclose(FILE *stream)
{
  return fclose(stream);
}


// --- Function: .__stack_chk_fail ---
// attributes: thunk
void __noreturn __stack_chk_fail()
{
  _stack_chk_fail();
}


// --- Function: .memset ---
// attributes: thunk
void *memset(void *s, int c, size_t n)
{
  return memset(s, c, n);
}


// --- Function: .read ---
// attributes: thunk
ssize_t read(int fd, void *buf, size_t nbytes)
{
  return read(fd, buf, nbytes);
}


// --- Function: .fgets ---
// attributes: thunk
char *fgets(char *s, int n, FILE *stream)
{
  return fgets(s, n, stream);
}


// --- Function: .calloc ---
// attributes: thunk
void *calloc(size_t nmemb, size_t size)
{
  return calloc(nmemb, size);
}


// --- Function: .putc ---
// attributes: thunk
int putc(int c, FILE *stream)
{
  return putc(c, stream);
}


// --- Function: .memcpy ---
// attributes: thunk
void *memcpy(void *dest, const void *src, size_t n)
{
  return memcpy(dest, src, n);
}


// --- Function: .fflush ---
// attributes: thunk
int fflush(FILE *stream)
{
  return fflush(stream);
}


// --- Function: .__printf_chk ---
// attributes: thunk
__int64 __printf_chk()
{
  return _printf_chk();
}


// --- Function: .setvbuf ---
// attributes: thunk
int setvbuf(FILE *stream, char *buf, int modes, size_t n)
{
  return setvbuf(stream, buf, modes, n);
}


// --- Function: .fopen ---
// attributes: thunk
FILE *fopen(const char *filename, const char *modes)
{
  return fopen(filename, modes);
}


// --- Function: .perror ---
// attributes: thunk
void perror(const char *s)
{
  perror(s);
}


// --- Function: .exit ---
// attributes: thunk
void __noreturn exit(int status)
{
  exit(status);
}


// --- Function: .getrandom ---
// attributes: thunk
__int64 getrandom()
{
  return getrandom();
}


// --- Function: sub_12A0 ---
void __fastcall __noreturn sub_12A0(const char *a1)
{
  perror(a1);
  exit(1);
}


// --- Function: main ---
void __fastcall main(int a1, char **a2, char **a3)
{
  unsigned __int64 v3; // rbx
  unsigned __int64 v4; // rsi
  __int64 v5; // rax
  int v6; // eax
  unsigned int v7; // ebx
  unsigned int v8; // er10
  FILE *v9; // rdi
  unsigned __int64 v10; // rax

  v3 = 0LL;
  setvbuf(stdin, 0LL, 2, 0LL);
  setvbuf(stdout, 0LL, 2, 0LL);
  while ( 1 )
  {
    while ( 1 )
    {
      v4 = 8 - v3;
      v5 = getrandom();
      if ( v5 < 0 )
        break;
      v3 += v5;
      if ( v3 > 7 )
      {
        qword_68E0 = 0xA00000000LL;
        qword_68E8 = qword_68D0;
        qword_68D0 = (__int64)&qword_68E0;
        v6 = sub_30C0(0LL, v4);
        if ( v6 >= 0 )
        {
          sub_2BE0((unsigned int)v6, 4276944897LL);
          v7 = sub_30C0(0LL, 4276944897LL);
          dword_6014 = v7;
          dword_6010 = sub_30C0(0LL, 4276944897LL);
          if ( ((dword_6010 | v7) & 0x80000000) == 0 )
          {
            sub_2BE0(v7, 2185404417LL);
            sub_2BE0(v8, 2185408514LL);
            sub_31B0(&unk_6040, 1LL, 0LL);
            sub_31B0(&qword_60C0, 2LL, 1LL);
            sub_31B0(&qword_6068, 3LL, 0LL);
            sub_31B0(&qword_6090, 4LL, 0LL);
            puts("relay-9 online");
            puts("records are sealed until the workspace agrees");
            while ( 1 )
            {
              puts(&byte_41AC);
              puts("1. open pipe");
              puts("2. mirror pipe");
              puts("3. drop pipe");
              puts("4. send packet");
              puts("5. trace packet");
              puts("6. open workspace");
              puts("7. attach shelf");
              puts("8. fetch slice");
              puts("9. store slice");
              puts("10. sync ledger");
              puts("11. stage voucher");
              puts("12. discard voucher");
              puts("13. claim record");
              __printf_chk();
              v9 = stdout;
              fflush(stdout);
              v10 = sub_2D40(v9, "> ");
              if ( v10 <= 0xD )
                break;
              puts("?");
            }
            __asm { jmp     rax }
          }
        }
        JUMPOUT(0x12E2LL);
      }
    }
    if ( *__errno_location() != 4 )
      JUMPOUT(0x12CALL);
  }
}


// --- Function: start ---
// positive sp value has been detected, the output may be wrong!
void __fastcall __noreturn start(__int64 a1, __int64 a2, void (*a3)(void))
{
  __int64 v3; // rax
  int v4; // esi
  __int64 v5; // [rsp-8h] [rbp-8h] BYREF
  char *retaddr; // [rsp+0h] [rbp+0h] BYREF

  v4 = v5;
  v5 = v3;
  _libc_start_main((int (__fastcall *)(int, char **, char **))main, v4, &retaddr, 0LL, 0LL, a3, &v5);
  __halt();
}


// --- Function: sub_2810 ---
void *sub_2810()
{
  return &unk_6018;
}


// --- Function: sub_2840 ---
__int64 sub_2840()
{
  return 0LL;
}


// --- Function: sub_2880 ---
void *sub_2880()
{
  void *result; // rax

  if ( !byte_6038 )
  {
    if ( &__cxa_finalize )
      _cxa_finalize(off_6008);
    result = sub_2810();
    byte_6038 = 1;
  }
  return result;
}


// --- Function: sub_28C0 ---
// attributes: thunk
__int64 sub_28C0()
{
  return sub_2840();
}


// --- Function: sub_28D0 ---
unsigned __int64 __fastcall sub_28D0(__int64 a1)
{
  unsigned __int64 v1; // rdx

  v1 = *(unsigned int *)(a1 + 36) ^ __ROL8__(*(_QWORD *)(a1 + 24), 19) ^ __ROL8__(*(_QWORD *)(a1 + 8), 7) ^ ((unsigned __int64)*(unsigned int *)(a1 + 32) << 32) ^ *(_QWORD *)(a1 + 16) ^ *(_QWORD *)a1 ^ 0x43514B3D9F2A1187LL;
  return ((0x94D049BB133111EBLL
         * (((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))))) >> 31) ^ (0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30)))));
}


// --- Function: sub_2950 ---
unsigned __int64 __fastcall sub_2950(__int64 a1)
{
  unsigned __int64 v1; // rax
  unsigned __int64 v2; // rax

  v1 = *(unsigned int *)(a1 + 36) ^ __ROL8__(*(_QWORD *)(a1 + 24), 29) ^ __ROL8__(*(_QWORD *)(a1 + 16), 17) ^ __ROL8__(*(_QWORD *)(a1 + 8), 5) ^ *(_QWORD *)a1 ^ ((unsigned __int64)*(unsigned int *)(a1 + 32) << 32) ^ 0x80D1F337A11C290BLL;
  v2 = 0x94D049BB133111EBLL
     * ((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) >> 27));
  return (v2 >> 31) ^ v2;
}


// --- Function: sub_29D0 ---
unsigned __int64 __fastcall sub_29D0(__int64 a1)
{
  unsigned __int64 v1; // rax
  unsigned __int64 v2; // rax

  v1 = *(unsigned int *)(a1 + 52) ^ __ROL8__(*(_QWORD *)(a1 + 40), 31) ^ __ROL8__(*(_QWORD *)(a1 + 24), 23) ^ __ROL8__(*(_QWORD *)(a1 + 16), 13) ^ __ROL8__(*(_QWORD *)(a1 + 8), 3) ^ ((unsigned __int64)*(unsigned int *)(a1 + 48) << 32) ^ *(_QWORD *)(a1 + 32) ^ *(_QWORD *)a1 ^ 0x9B2C76A1570C4D35LL;
  v2 = 0x94D049BB133111EBLL
     * ((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) ^ ((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) >> 27));
  return (v2 >> 31) ^ v2;
}


// --- Function: sub_2A60 ---
unsigned __int64 __fastcall sub_2A60(__int64 a1)
{
  unsigned __int64 v1; // rdx

  v1 = *(unsigned int *)(a1 + 28) ^ __ROR8__(*(_QWORD *)(a1 + 16), 23) ^ __ROL8__(*(_QWORD *)(a1 + 8), 11) ^ *(_QWORD *)a1 ^ ((unsigned __int64)*(unsigned int *)(a1 + 24) << 32) ^ 0x321F0CC8C7A4B621LL;
  return ((0x94D049BB133111EBLL
         * (((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))))) >> 31) ^ (0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v1 ^ (v1 >> 30)))));
}


// --- Function: sub_2AD0 ---
unsigned __int64 __fastcall sub_2AD0(_QWORD *a1)
{
  __int64 v1; // rax
  __int64 v2; // rdx
  unsigned __int64 v3; // rdx

  v1 = __ROL8__(a1[1], 9) ^ __ROR8__(a1[4], 31) ^ a1[2] ^ *a1;
  v2 = __ROL8__(a1[3], 21);
  v3 = 0xBF58476D1CE4E5B9LL * (v2 ^ v1 ^ 0x6E34F88BD14A2039LL ^ ((v2 ^ v1 ^ 0x6E34F88BD14A2039uLL) >> 30));
  return ((0x94D049BB133111EBLL * (v3 ^ (v3 >> 27))) >> 31) ^ (0x94D049BB133111EBLL * (v3 ^ (v3 >> 27)));
}


// --- Function: sub_2B40 ---
unsigned __int64 __fastcall sub_2B40(__int64 a1, __int64 a2, __int64 a3)
{
  char v4; // cl
  unsigned __int64 v5; // rsi
  unsigned __int64 v6; // rdx

  v4 = a3 + 17;
  v5 = 0xBF58476D1CE4E5B9LL
     * ((a2 - 0x61C8864680B583EBLL * a3) ^ ((unsigned __int64)(a2 - 0x61C8864680B583EBLL * a3) >> 30));
  v6 = 0xBF58476D1CE4E5B9LL
     * (a2 ^ (a3 << 32) ^ 0x151AE9CFBD21C913LL ^ ((a2 ^ (a3 << 32) ^ 0x151AE9CFBD21C913uLL) >> 30));
  return __ROL8__(
           (0x94D049BB133111EBLL * ((v5 >> 27) ^ v5)) ^ a1 ^ ((0x94D049BB133111EBLL * ((v5 >> 27) ^ v5)) >> 31),
           v4)
       + (((0x94D049BB133111EBLL * ((v6 >> 27) ^ v6)) >> 31) ^ (0x94D049BB133111EBLL * ((v6 >> 27) ^ v6)));
}


// --- Function: sub_2BE0 ---
__int64 __fastcall sub_2BE0(int a1, unsigned __int64 a2)
{
  __int64 result; // rax
  unsigned __int64 v3; // rsi

  for ( result = 0LL; result != 512; ++result )
  {
    v3 = 0xBF58476D1CE4E5B9LL
       * ((a2 + result * 8 - 0x61C8864680B583EBLL) ^ ((a2 + result * 8 - 0x61C8864680B583EBLL) >> 30));
    a2 = ((0x94D049BB133111EBLL * ((v3 >> 27) ^ v3)) >> 31) ^ (0x94D049BB133111EBLL * ((v3 >> 27) ^ v3));
    qword_ACE0[512 * (__int64)a1 + result] = a2;
  }
  return result * 8;
}


// --- Function: sub_2C60 ---
__int64 __fastcall sub_2C60(unsigned __int64 a1, char *a2, __int64 a3)
{
  unsigned int v4; // ecx
  unsigned __int64 v5; // rax
  __int64 v6; // rdi
  char *v7; // rsi

  v4 = 0;
  v5 = a1 >> 12;
  if ( (unsigned int)(a1 >> 12) <= 0x3FF )
  {
    v6 = a1 & 0xFFF;
    if ( (unsigned __int64)(a3 + v6) <= 0x1000 )
    {
      if ( byte_A8E0[(int)v5] )
      {
        v7 = (char *)&qword_ACE0[512 * (__int64)(int)v5] + v6;
        *(_QWORD *)&a2[(unsigned int)a3 - 8] = *(_QWORD *)&v7[(unsigned int)a3 - 8];
        qmemcpy(a2, v7, 8LL * ((unsigned int)(a3 - 1) >> 3));
        return 1;
      }
    }
  }
  return v4;
}


// --- Function: sub_2CD0 ---
void __fastcall sub_2CD0(void *buf, size_t nbytes)
{
  size_t i; // rbx
  ssize_t v4; // rax

  for ( i = nbytes; i; i -= v4 )
  {
    while ( 1 )
    {
      v4 = read(0, buf, i);
      if ( v4 >= 0 )
        break;
      if ( *__errno_location() != 4 )
        sub_12A0("read");
    }
    if ( !v4 )
    {
      puts("bye");
      exit(0);
    }
    buf = (char *)buf + v4;
  }
}


// --- Function: sub_2D40 ---
__int64 sub_2D40()
{
  __int64 v0; // rbx
  char buf[73]; // [rsp+Fh] [rbp-69h] BYREF
  unsigned __int64 v3; // [rsp+58h] [rbp-20h]

  v0 = 0LL;
  v3 = __readfsqword(0x28u);
  do
  {
    sub_2CD0(buf, 1uLL);
    if ( buf[0] == 10 )
      break;
    buf[++v0] = buf[0];
  }
  while ( v0 != 63 );
  buf[v0 + 1] = 0;
  return __isoc23_strtoull();
}


// --- Function: sub_2DD0 ---
__int64 __fastcall sub_2DD0(__int64 a1, __int64 a2, int a3, __int64 a4, __int64 a5, __int64 a6, unsigned __int64 *a7)
{
  __int64 v7; // r10
  unsigned __int64 v8; // rax
  unsigned __int64 v9; // r8
  unsigned __int64 v10; // rdx
  unsigned __int64 v11; // rsi
  unsigned __int64 v12; // rdx

  v7 = a3;
  v8 = a5 ^ __ROL8__(
              a1
            + (((0x94D049BB133111EBLL
               * (((0xBF58476D1CE4E5B9LL
                  * ((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30))))) >> 31) ^ (0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ (v7 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30)))))),
              (((-(char)a3 & 0xD) + 7 * a4) & 0x1F) + 9);
  v9 = a3 ^ (a4 << 32) ^ a5 ^ 0xA6D9B3C81D0F77A9LL;
  if ( (__ROL8__(a1, 23) ^ (v8
                          + a2
                          + (((0x94D049BB133111EBLL
                             * (((0xBF58476D1CE4E5B9LL * (v9 ^ (v9 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL
                                                                                    * (v9 ^ (v9 >> 30))))) >> 31) ^ (0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * (v9 ^ (v9 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v9 ^ (v9 >> 30)))))))) != a6 )
    return 0LL;
  v10 = v8 >> 12;
  if ( (unsigned int)(v8 >> 12) > 0x3FF )
    return 0LL;
  if ( !byte_A8E0[(int)v10] )
    return 0LL;
  v11 = v8 & 0xF ^ (v10 << 17) & 0x1FFFFFFFE0000LL ^ (4 * v7) ^ (32 * a4) ^ 0x2B992DDFA23249D6LL;
  v12 = 0x94D049BB133111EBLL
      * (((0xBF58476D1CE4E5B9LL * (v11 ^ (v11 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v11 ^ (v11 >> 30))));
  if ( (unsigned __int8)(v12 ^ (v8 >> 4)) ^ (unsigned __int8)(v12 >> 31) )
    return 0LL;
  *a7 = v8;
  return 1LL;
}


// --- Function: sub_2F50 ---
__int64 __fastcall sub_2F50(__int64 a1, unsigned __int64 a2, char a3, _DWORD *a4, __int64 *a5)
{
  __int64 result; // rax
  __int64 *v9; // rax
  __int64 *v10; // rax
  unsigned __int8 v11; // al
  __int64 v12; // [rsp+0h] [rbp-68h]
  __int64 v13; // [rsp+8h] [rbp-60h]
  unsigned __int64 v14; // [rsp+18h] [rbp-50h] BYREF
  unsigned __int64 v15[9]; // [rsp+20h] [rbp-48h] BYREF

  v15[1] = __readfsqword(0x28u);
  if ( !a1 || !*(_BYTE *)a1 || *(_BYTE *)(a1 + 1) )
    return 0LL;
  v12 = *(_QWORD *)(a1 + 16);
  v13 = *(_QWORD *)(a1 + 24);
  v9 = &qword_ACE0[512 * (__int64)*(int *)(a1 + 4) + 2 * (unsigned __int8)(a2 >> 20)];
  if ( !(unsigned __int8)sub_2DD0(v12, v13, 0, (unsigned __int8)(a2 >> 20), *v9, v9[1], &v14)
    || (~(_BYTE)v14 & 9) != 0
    || (v10 = &qword_ACE0[512 * (__int64)(int)(v14 >> 12) + 2 * (unsigned __int8)(a2 >> 12)],
        result = sub_2DD0(v12, v13, 1, (unsigned __int8)(a2 >> 12), *v10, v10[1], v15),
        !(_BYTE)result)
    || (~LOBYTE(v15[0]) & 3) != 0
    || a3 && (v15[0] & 4) == 0 )
  {
    v11 = *(_BYTE *)(a1 + 40) + 1;
    *(_BYTE *)(a1 + 40) = v11;
    if ( v11 > 2u )
      *(_BYTE *)(a1 + 1) = 1;
    return 0LL;
  }
  *a4 = v15[0] >> 12;
  *a5 = a2 & 0xFFF;
  return result;
}


// --- Function: sub_30C0 ---
__int64 __fastcall sub_30C0(int a1)
{
  __int64 v1; // rax
  __int64 v2; // rdx
  int v3; // ecx
  unsigned int v4; // er9
  __int64 *v5; // rsi
  unsigned int v6; // edx
  __int64 *v7; // rax
  __int64 v8; // rdx
  _BYTE *v9; // rsi
  _QWORD *v10; // rdx

  v1 = a1;
  while ( 1 )
  {
    v2 = qword_6880[v1];
    if ( v2 )
      break;
    if ( (_DWORD)++v1 == 11 )
      return (unsigned int)-1;
  }
  v3 = v1;
  qword_6880[(int)v1] = *(_QWORD *)(v2 + 8);
  v4 = *(_DWORD *)v2;
  *(_QWORD *)(v2 + 8) = 0LL;
  if ( a1 < (int)v1 )
  {
    v5 = &qword_6880[(int)v1];
    do
    {
      --v3;
      --v5;
      v6 = v4 + (1 << v3);
      v7 = &qword_68E0[2 * (int)v6];
      *(_DWORD *)v7 = v6;
      v8 = *v5;
      *((_DWORD *)v7 + 1) = v3;
      *v5 = (__int64)v7;
      v7[1] = v8;
    }
    while ( a1 != v3 );
  }
  v9 = &byte_A8E0[v4];
  v10 = &qword_ACE0[512 * (__int64)(int)v4];
  do
  {
    *v9++ = 1;
    memset(v10, 0, 0x1000uLL);
    v10 += 512;
  }
  while ( v10 != &qword_ACE0[512 * ((int)v4 + (__int64)(1 << a1))] );
  return v4;
}


// --- Function: sub_31B0 ---
unsigned __int64 __fastcall sub_31B0(__int64 *a1, unsigned int a2, char a3)
{
  __int64 v5; // r13
  __int64 v6; // r12
  __int64 v7; // rbx
  __int64 v8; // r14
  int v9; // edi
  __int64 v10; // r13
  int v11; // edi
  __int64 v12; // rbx
  int v13; // er10
  __int64 v14; // rsi
  __int64 v15; // rdi
  __int64 v16; // rcx
  __int64 v17; // r10
  __int64 v18; // rdx
  char *v19; // r13
  char *v20; // rbx
  _QWORD *v21; // r12
  _QWORD *v22; // r14
  __int64 v23; // rsi
  __int64 v24; // rdi
  _QWORD *v25; // r8
  int v26; // er11
  __int64 v27; // r9
  unsigned __int64 v28; // rax
  unsigned __int64 result; // rax
  __int64 v30; // r8
  unsigned __int64 v32; // [rsp+0h] [rbp-98h]
  _QWORD *v33; // [rsp+28h] [rbp-70h]
  int v34; // [rsp+30h] [rbp-68h]
  __int64 v35; // [rsp+40h] [rbp-58h]
  int v36; // [rsp+48h] [rbp-50h]
  int v37; // [rsp+4Ch] [rbp-4Ch]
  __int64 v38; // [rsp+50h] [rbp-48h]
  int v39; // [rsp+58h] [rbp-40h]

  v5 = (int)sub_30C0(0);
  v6 = (int)sub_30C0(0);
  v7 = (int)sub_30C0(0);
  v8 = (int)sub_30C0(0);
  if ( (int)(sub_30C0(0) | v8 | v7 | v6 | v5) < 0 )
    JUMPOUT(0x12BELL);
  v9 = v5;
  v10 = v5 << 12;
  sub_2BE0(v9, a2 + 4096);
  sub_2BE0(v6, a2 + 0x2000);
  v11 = v7;
  v12 = v7 << 12;
  sub_2BE0(v11, a2 + 12288);
  sub_2BE0(v8, a2 + 0x4000);
  sub_2BE0(v13, a2 + 20480);
  v16 = v12;
  v14 = v6 << 12;
  v15 = v8 << 12;
  LOBYTE(v16) = v12 | 0x90;
  v35 = v17 | 0x1D0;
  v18 = v10 | 0x120;
  v19 = (char *)qword_ACE0 + v10;
  v20 = (char *)qword_ACE0 + v12;
  v21 = &qword_ACE0[512 * v6];
  v22 = &qword_ACE0[512 * v8];
  v23 = v14 | 0x260;
  v24 = v15 | 0x330;
  v25 = (_QWORD *)((char *)qword_ACE0 + v17);
  v33 = (_QWORD *)((char *)&qword_ACE0[58] + v17);
  if ( a3 )
  {
    v34 = 826366247;
    v26 = 23841;
    v27 = 0LL;
    v37 = 655894552;
    v38 = 0x40000000081LL;
    v36 = 3;
    v39 = 4;
    v32 = 1169LL;
  }
  else
  {
    v37 = 655894544;
    v34 = a2 + 826366240;
    v26 = a2 + 23842;
    v39 = 2;
    v38 = (a2 + 256) ^ 0x40002004081LL;
    v36 = a2 & 1;
    v27 = v18;
    v32 = (a2 + 64) ^ 0x8000000000002491LL;
  }
  *a1 = v18;
  a1[3] = v24;
  a1[4] = v35;
  a1[1] = v23;
  a1[2] = v16;
  *((_QWORD *)v19 + 36) = v18;
  *((_QWORD *)v19 + 38) = ((0x94D049BB133111EBLL
                          * (((0xBF58476D1CE4E5B9LL * ((257 * a2 + 0x716A0F116F102009LL) ^ 0x1C5A83C45LL)) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((257 * a2 + 0x716A0F116F102009LL) ^ 0x1C5A83C45LL)))) >> 31) ^ (0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * ((257 * a2 + 0x716A0F116F102009LL) ^ 0x1C5A83C45LL)) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((257 * a2 + 0x716A0F116F102009LL) ^ 0x1C5A83C45LL))));
  *((_DWORD *)v19 + 80) = 3 * a2 + 20480;
  *((_QWORD *)v19 + 37) = v23;
  *((_DWORD *)v19 + 81) = v34;
  *((_QWORD *)v19 + 39) = ((0x94D049BB133111EBLL
                          * ((0xBF58476D1CE4E5B9LL * ((a2 + 0x1111111100000000LL) ^ 0x44444444)) ^ ((0xBF58476D1CE4E5B9LL * ((a2 + 0x1111111100000000LL) ^ 0x44444444)) >> 27))) >> 31) ^ (0x94D049BB133111EBLL * ((0xBF58476D1CE4E5B9LL * ((a2 + 0x1111111100000000LL) ^ 0x44444444)) ^ ((0xBF58476D1CE4E5B9LL * ((a2 + 0x1111111100000000LL) ^ 0x44444444)) >> 27)));
  v21[77] = v18;
  v21[79] = v24;
  *((_DWORD *)v21 + 161) = v37;
  v21[76] = v23;
  v21[78] = v16;
  *((_DWORD *)v21 + 160) = v26;
  *((_QWORD *)v20 + 21) = v35;
  *((_QWORD *)v20 + 20) = v24;
  *((_QWORD *)v20 + 22) = v38;
  *((_QWORD *)v20 + 18) = v16;
  *((_DWORD *)v20 + 48) = 9 * a2 + 28672;
  *((_QWORD *)v20 + 19) = v23;
  *((_DWORD *)v20 + 49) = v36;
  *((_QWORD *)v20 + 23) = -1LL;
  v22[102] = v24;
  *((_DWORD *)v22 + 210) = 5 * a2 + 36864;
  v22[103] = v35;
  *((_DWORD *)v22 + 211) = v39;
  v22[104] = v27;
  v25[60] = v32;
  v25[58] = v35;
  v25[59] = v16;
  v25[61] = -1LL;
  v28 = 0xBF58476D1CE4E5B9LL * ((7 * a2 - 0x5B2C6E4883FFDFFFLL) ^ 0x2934E46DDLL);
  v25[62] = ((0x94D049BB133111EBLL * ((v28 >> 27) ^ v28)) >> 31) ^ (0x94D049BB133111EBLL * ((v28 >> 27) ^ v28));
  *((_QWORD *)v19 + 41) = sub_28D0((__int64)(v19 + 288));
  v21[81] = sub_2950((__int64)(v21 + 76));
  *((_QWORD *)v20 + 25) = sub_29D0((__int64)(v20 + 144));
  v22[106] = sub_2A60((__int64)(v22 + 102));
  result = sub_2AD0(v33);
  *(_QWORD *)(v30 + 504) = result;
  return result;
}


// --- Function: sub_3620 ---
unsigned __int64 __fastcall sub_3620(__int64 a1, __int64 a2, int a3, __int64 a4, unsigned int a5, __int64 a6)
{
  __int64 v6; // rax
  unsigned __int64 v7; // r8
  unsigned __int64 v8; // r9

  v6 = a5;
  v7 = a6 | ((unsigned __int64)a5 << 12);
  v8 = (4LL * a3) ^ (v6 << 17) ^ a6 ^ (32 * a4) ^ 0x2B992DDFA23249D6LL;
  return (v7 | (16
              * ((unsigned __int16)(4587
                                  * (((0xBF58476D1CE4E5B9LL * (v8 ^ (v8 >> 30))) >> 27) ^ (-6727 * (v8 ^ (v8 >> 30))))) ^ (unsigned __int16)((0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * (v8 ^ (v8 >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * (v8 ^ (v8 >> 30))))) >> 31))) & 0xFF0) ^ __ROL8__(a1 + (((0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30))))) >> 31) ^ (0x94D049BB133111EBLL * (((0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30))) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582LL ^ (((a4 << 32) ^ ((__int64)a3 << 12) ^ 0x4D0F1A2C77B90582uLL) >> 30)))))), (((-(char)a3 & 0xD) + 7 * a4) & 0x1F) + 9);
}


// --- Function: sub_3760 ---
int sub_3760()
{
  unsigned __int64 v0; // rdx
  __int64 v1; // rax
  const __m128i *v2; // rax
  __int64 v3; // rdx
  unsigned __int64 v4; // rax
  __int64 v5; // rcx
  __int64 v6; // r8
  __int64 v7; // rax
  unsigned __int64 v8; // rax
  __int64 v9; // rdi
  const __m128i *v10; // rax
  __m128i v11; // xmm4
  __m128i v12; // xmm5
  __int64 v13; // r9
  unsigned __int64 v14; // rax
  __int64 v15; // r8
  __int64 v16; // r9
  unsigned __int64 v17; // rax
  __int64 v18; // rcx
  const __m128i *v19; // rsi
  __m128i v20; // xmm7
  __int64 v21; // r10
  __m128i v22; // xmm6
  __m128i v23; // xmm7
  unsigned __int64 v24; // rax
  __int64 v25; // r9
  __int64 v26; // r11
  unsigned __int64 v27; // rax
  __int64 v28; // r9
  __int64 v29; // r10
  _QWORD *v30; // r11
  unsigned __int64 v31; // rax
  unsigned __int64 v32; // rax
  unsigned __int64 v33; // rax
  FILE *v34; // rbx
  __int64 v36[3]; // [rsp+0h] [rbp-1C8h] BYREF
  unsigned int v37; // [rsp+18h] [rbp-1B0h]
  int v38; // [rsp+1Ch] [rbp-1ACh]
  __int64 v39; // [rsp+20h] [rbp-1A8h]
  __m128i v40; // [rsp+30h] [rbp-198h] BYREF
  __m128i v41; // [rsp+40h] [rbp-188h]
  __m128i v42; // [rsp+50h] [rbp-178h]
  __m128i v43; // [rsp+60h] [rbp-168h] BYREF
  __m128i v44; // [rsp+70h] [rbp-158h]
  __m128i v45; // [rsp+80h] [rbp-148h]
  __int64 v46[2]; // [rsp+90h] [rbp-138h] BYREF
  __int64 v47; // [rsp+A0h] [rbp-128h]
  __int64 v48; // [rsp+B0h] [rbp-118h]
  __int64 v49; // [rsp+B8h] [rbp-110h]
  __m128i v50; // [rsp+C0h] [rbp-108h] BYREF
  __m128i v51; // [rsp+D0h] [rbp-F8h]
  __m128i v52; // [rsp+E0h] [rbp-E8h]
  __m128i v53; // [rsp+F0h] [rbp-D8h]
  char s[168]; // [rsp+100h] [rbp-C8h] BYREF
  unsigned __int64 v55; // [rsp+1A8h] [rbp-20h]

  v55 = __readfsqword(0x28u);
  v0 = (unsigned __int64)qword_60C0 >> 12;
  if ( (unsigned int)((unsigned __int64)qword_60C0 >> 12) > 0x3FF )
    goto LABEL_6;
  v1 = qword_60C0 & 0xFFF;
  if ( (unsigned __int64)(v1 + 48) > 0x1000 )
    goto LABEL_6;
  if ( !byte_A8E0[(int)v0] )
    goto LABEL_6;
  v2 = (const __m128i *)((char *)&qword_ACE0[512 * (__int64)(int)v0] + v1);
  v3 = v2->m128i_i64[0];
  v40 = _mm_loadu_si128(v2);
  v41 = _mm_loadu_si128(v2 + 1);
  v42 = _mm_loadu_si128(v2 + 2);
  if ( qword_60C0 != v3 )
    goto LABEL_6;
  v4 = sub_28D0((__int64)&v40);
  if ( v42.m128i_i64[1] != v4 )
    goto LABEL_6;
  v8 = (unsigned __int64)v40.m128i_i64[1] >> 12;
  if ( (unsigned int)((unsigned __int64)v40.m128i_i64[1] >> 12) > 0x3FF )
    goto LABEL_6;
  v9 = v40.m128i_i16[4] & 0xFFF;
  if ( (unsigned __int64)(v9 + 48) > 0x1000 )
    goto LABEL_6;
  if ( !*(_BYTE *)(v6 + (int)v8) )
    goto LABEL_6;
  v10 = (const __m128i *)((char *)&qword_ACE0[512 * (__int64)(int)v8] + v9);
  v11 = _mm_loadu_si128(v10 + 1);
  v12 = _mm_loadu_si128(v10 + 2);
  v13 = v10->m128i_i64[0];
  v43 = _mm_loadu_si128(v10);
  v44 = v11;
  v45 = v12;
  if ( v40.m128i_i64[1] != v13 )
    goto LABEL_6;
  if ( v5 != v43.m128i_i64[1] )
    goto LABEL_6;
  v14 = sub_2950((__int64)&v43);
  if ( v45.m128i_i64[1] != v14 )
    goto LABEL_6;
  v17 = (unsigned __int64)v44.m128i_i64[0] >> 12;
  if ( (unsigned int)((unsigned __int64)v44.m128i_i64[0] >> 12) > 0x3FF )
    goto LABEL_6;
  v18 = v44.m128i_i16[0] & 0xFFF;
  if ( (unsigned __int64)(v18 + 64) > 0x1000 )
    goto LABEL_6;
  if ( !*(_BYTE *)(v15 + (int)v17) )
    goto LABEL_6;
  v19 = (const __m128i *)((char *)&qword_ACE0[512 * (__int64)(int)v17] + v18);
  v20 = _mm_loadu_si128(v19 + 1);
  v21 = v19->m128i_i64[0];
  v50 = _mm_loadu_si128(v19);
  v22 = _mm_loadu_si128(v19 + 2);
  v51 = v20;
  v23 = _mm_loadu_si128(v19 + 3);
  v52 = v22;
  v53 = v23;
  if ( v44.m128i_i64[0] != v21 )
    goto LABEL_6;
  if ( v16 == v50.m128i_i64[1]
    && (v24 = sub_29D0((__int64)&v50), v53.m128i_i64[1] == v24)
    && (unsigned __int8)sub_2C60(v44.m128i_u64[1], (char *)v36, 40LL)
    && v25 == v36[0]
    && v25 == v51.m128i_i64[0]
    && (v27 = sub_2A60(v26), v39 == v27)
    && (unsigned __int8)sub_2C60(v51.m128i_u64[1], (char *)v46, 48LL)
    && v28 == v46[0]
    && v29 == v46[1]
    && v28 == v36[1]
    && (v31 = sub_2AD0(v30), v49 == v31)
    && v42.m128i_i32[1] == 826366247
    && v45.m128i_i32[1] == 655894552
    && v53.m128i_i32[1] == 3
    && v38 == 4
    && (v52.m128i_i64[0] & 0x40002004081LL) == 0x40002004081LL
    && (~v47 & 0x8000000000002491LL) == 0
    && (v32 = ((unsigned __int64)v45.m128i_u32[0] << 32) ^ __ROL8__(v48, 15) ^ v53.m128i_u32[0] ^ v41.m128i_i64[0] ^ v47 ^ ((unsigned __int64)v37 << 7) ^ 0x43B8D13D98A22104LL,
        v33 = 0x94D049BB133111EBLL
            * (((0xBF58476D1CE4E5B9LL * ((v32 >> 30) ^ v32)) >> 27) ^ (0xBF58476D1CE4E5B9LL * ((v32 >> 30) ^ v32))),
        v41.m128i_i64[1] == ((v33 >> 31) ^ v33)) )
  {
    v34 = fopen("flag.txt", "r");
    if ( v34 || (v34 = fopen("/flag", "r")) != 0LL )
    {
      if ( fgets(s, 160, v34) )
        __printf_chk();
      else
        puts("empty");
      fclose(v34);
      return v55 - __readfsqword(0x28u);
    }
    else
    {
      LODWORD(v7) = puts("missing");
    }
  }
  else
  {
LABEL_6:
    LODWORD(v7) = puts("closed");
  }
  return v7;
}


// --- Function: .term_proc ---
void term_proc()
{
  ;
}


