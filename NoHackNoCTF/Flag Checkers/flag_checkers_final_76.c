// --- Function: start ---
__int64 start()
{
  unsigned __int64 v0; // kr00_8
  signed __int64 v1; // rax
  _BYTE *v2; // rsi
  __int64 v3; // rdi
  int v4; // ecx
  _DWORD *v5; // rsi
  __int64 v6; // rdi
  int v7; // ecx
  signed __int64 v8; // rax
  unsigned __int64 v9; // kr08_8
  signed __int64 v10; // rax
  u32 *v11; // r8
  u32 v12; // er9
  signed __int64 v13; // rax
  signed __int64 v14; // rax
  u32 *v15; // r8
  u32 v16; // er9
  signed __int64 v17; // rax
  signed __int64 v18; // rax

  v0 = __readeflags();
  __writeeflags(v0);
  v1 = sys_mmap(0x30000000uLL, 0x2000uLL, 7uLL, 0x31uLL, 0xFFFFFFFFFFFFFFFFLL, 0LL);
  v2 = &unk_402038;
  v3 = 805310464LL;
  v4 = 11;
  do
  {
    *(_BYTE *)v3++ = *v2++ ^ 0x5A;
    --v4;
  }
  while ( v4 );
  v5 = &unk_402020;
  v6 = 805306432LL;
  v7 = 6;
  do
  {
    *(_DWORD *)v6 = *v5++ ^ 0xA5A5A5A5;
    v6 += 4LL;
    --v7;
  }
  while ( v7 );
  MEMORY[0x30000060] = sub_40130E;
  MEMORY[0x30000068] = (__int64 (__fastcall *)(_QWORD))sub_4013AD;
  v8 = sys_read(0, (char *)0x30000100, 0xC0uLL);
  MEMORY[0x30000010] = 0xF1E2D3C4B5A6978LL;
  MEMORY[0x30000000] = 0;
  MEMORY[0x30000004] = 0;
  MEMORY[0x30000018] = 0;
  MEMORY[0x30000068](0LL);
  v9 = __readeflags();
  __writeeflags(v9);
  v10 = sys_fork();
  if ( (_DWORD)v10 )
  {
    v13 = sys_fork();
    if ( (_DWORD)v13 )
      dword_402510 = 0;
    else
      dword_402510 = 2;
  }
  else
  {
    dword_402510 = 1;
  }
  while ( !MEMORY[0x30000018] )
  {
    if ( MEMORY[0x30000000] == dword_402510 )
    {
      sub_4011ED();
      v17 = sys_futex((u32 *)0x30000000, 1, 0x7FFFFFFFu, 0LL, v15, v16);
    }
    else
    {
      v14 = sys_futex((u32 *)0x30000000, 0, MEMORY[0x30000000], 0LL, v11, v12);
    }
  }
  if ( !dword_402510 )
    sub_401422();
  v18 = sys_exit(0);
  return sub_4011ED();
}


// --- Function: sub_4011E6 ---
void __noreturn sub_4011E6()
{
  BUG();
}


// --- Function: sub_4011ED ---
__int64 sub_4011ED()
{
  int v0; // er14
  unsigned int v1; // er15
  __int64 v2; // rbp
  unsigned __int64 v3; // kr00_8
  unsigned __int64 v4; // kr10_8
  __int64 result; // rax
  unsigned int v6; // er14
  unsigned __int64 v7; // kr08_8
  __int64 v8; // [rsp-8h] [rbp-8h]

  v0 = MEMORY[0x30000004];
  v1 = MEMORY[0x30000004] % 0xFu;
  v2 = MEMORY[0x30000004] / 0xFu;
  v3 = __readeflags();
  __writeeflags(v3);
  if ( !v1 )
  {
    v4 = MEMORY[0x30000010] ^ _byteswap_uint64(*(_QWORD *)(8 * v2 + 0x30000100));
    MEMORY[0x30000008] = HIDWORD(v4);
    MEMORY[0x3000000C] = v4;
  }
  result = MEMORY[0x30000060](v1);
  if ( v1 == 14 )
  {
    MEMORY[0x30000010] = ((unsigned __int64)MEMORY[0x30000008] << 32) | MEMORY[0x3000000C];
    result = _byteswap_uint64(MEMORY[0x30000010]);
    *(_QWORD *)(8 * v2 + 0x30000200) = result;
  }
  v6 = v0 + 1;
  if ( v6 >= 0xFF )
  {
    MEMORY[0x30000018] = 1;
  }
  else
  {
    MEMORY[0x30000068](v6 % 0xF);
    MEMORY[0x30000004] = v6;
    MEMORY[0x30000000] = v6 % 3;
    v8 = v6 / 3;
    v7 = __readeflags();
    __writeeflags(v7);
    return v8;
  }
  return result;
}


// --- Function: sub_40130E ---
__int64 sub_40130E()
{
  int v0; // er13
  unsigned __int64 v1; // kr00_8
  __int64 result; // rax

  v0 = MEMORY[0x30000008];
  v1 = __readeflags();
  __writeeflags(v1);
  result = MEMORY[0x30001000]();
  MEMORY[0x30000008] = MEMORY[0x3000000C];
  MEMORY[0x3000000C] = result ^ v0;
  return result;
}


// --- Function: sub_4013AD ---
__int64 (__fastcall *__fastcall sub_4013AD(int a1))()
{
  unsigned __int64 v1; // kr00_8
  __int64 (__fastcall *result)(); // rax

  MEMORY[0x30001009] = (7 * a1 + 3) % 0x1Fu + 1;
  v1 = __readeflags();
  __writeeflags(v1);
  result = off_402000[(3 * (_BYTE)a1 + 1) & 3];
  MEMORY[0x30000020] = result;
  return result;
}


// --- Function: sub_401422 ---
signed __int64 sub_401422()
{
  __int64 v0; // rsi
  _BYTE *v1; // rdi
  int v2; // ecx
  char v3; // dl

  v0 = 805306880LL;
  v1 = &unk_402480;
  v2 = 136;
  v3 = 0;
  do
  {
    v3 |= *v1++ ^ *(_BYTE *)v0++;
    --v2;
  }
  while ( v2 );
  if ( v3 )
    return sys_write(1u, &buf[8], 6uLL);
  else
    return sys_write(1u, buf, 8uLL);
}


// --- Function: sub_4014CE ---
__int64 __fastcall sub_4014CE()
{
  unsigned int v1; // eax

  return (byte_402080[HIBYTE(v1)] << 24) | (byte_402080[BYTE2(v1)] << 16) | (byte_402080[BYTE1(v1)] << 8) | (unsigned int)byte_402080[(unsigned __int8)v1];
}


// --- Function: sub_4014D8 ---
__int64 __fastcall sub_4014D8()
{
  unsigned int v1; // eax

  return (byte_402180[HIBYTE(v1)] << 24) | (byte_402180[BYTE2(v1)] << 16) | (byte_402180[BYTE1(v1)] << 8) | (unsigned int)byte_402180[(unsigned __int8)v1];
}


// --- Function: sub_4014E2 ---
__int64 __fastcall sub_4014E2()
{
  unsigned int v1; // eax

  return (byte_402280[HIBYTE(v1)] << 24) | (byte_402280[BYTE2(v1)] << 16) | (byte_402280[BYTE1(v1)] << 8) | (unsigned int)byte_402280[(unsigned __int8)v1];
}


// --- Function: sub_4014EC ---
__int64 __fastcall sub_4014EC()
{
  unsigned int v1; // eax

  return (byte_402380[HIBYTE(v1)] << 24) | (byte_402380[BYTE2(v1)] << 16) | (byte_402380[BYTE1(v1)] << 8) | (unsigned int)byte_402380[(unsigned __int8)v1];
}


