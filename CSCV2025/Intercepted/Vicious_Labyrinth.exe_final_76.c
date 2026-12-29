// --- Function: sub_140001000 ---
_QWORD *sub_140001000()
{
  _QWORD *result; // rax

  result = operator new(8ui64);
  qword_140058D58 = (__int64)result;
  *result = &vftable::`vftable';
  return result;
}


// --- Function: sub_140001030 ---
__int64 __fastcall sub_140001030(__int64 a1)
{
  __int64 v1; // rcx
  __int64 v2; // rcx
  __int64 v3; // rcx
  char v5[32]; // [rsp+20h] [rbp-38h] BYREF

  LOBYTE(a1) = 16;
  sub_140003410(a1, v5, 32i64);
  (**(void (__fastcall ***)(__int64, char *))qword_140058D58)(qword_140058D58, v5);
  LOBYTE(v1) = -25;
  sub_140003410(v1, v5, 32i64);
  (**(void (__fastcall ***)(__int64, char *))qword_140058D58)(qword_140058D58, v5);
  LOBYTE(v2) = 23;
  sub_140003410(v2, v5, 32i64);
  (**(void (__fastcall ***)(__int64, char *))qword_140058D58)(qword_140058D58, v5);
  LOBYTE(v3) = -80;
  sub_140003410(v3, v5, 32i64);
  return (**(__int64 (__fastcall ***)(__int64, char *))qword_140058D58)(qword_140058D58, v5);
}


// --- Function: sub_1400010F0 ---
__int64 sub_1400010F0()
{
  int v1; // [rsp+40h] [rbp-18h] BYREF

  v1 = 0;
  return (*(__int64 (__fastcall **)(__int64, _QWORD, _QWORD, __int64 (__fastcall *)(), _QWORD, _DWORD, int *))(*(_QWORD *)qword_140058D58 + 120i64))(
           qword_140058D58,
           0i64,
           0i64,
           sub_140003510,
           0i64,
           0,
           &v1);
}


// --- Function: sub_140001150 ---
__int64 sub_140001150()
{
  int v1; // [rsp+40h] [rbp-18h] BYREF

  v1 = 0;
  return (*(__int64 (__fastcall **)(__int64, _QWORD, _QWORD, void (__fastcall __noreturn *)(), _QWORD, _DWORD, int *))(*(_QWORD *)qword_140058D58 + 120i64))(
           qword_140058D58,
           0i64,
           0i64,
           sub_140003980,
           0i64,
           0,
           &v1);
}


// --- Function: sub_1400011B0 ---
__int64 __fastcall sub_1400011B0(_BYTE *a1, _BYTE *a2)
{
  unsigned int v2; // esi
  unsigned __int64 v3; // r14
  __int64 v4; // r8
  __int64 v5; // rax
  __int64 v6; // rdi
  __int64 v7; // r9
  char v8; // bl
  __int64 v9; // r10
  __int64 v10; // r8
  unsigned __int8 v11; // al
  __int64 v12; // rbp
  unsigned __int8 v13; // bl
  unsigned __int8 v14; // r9
  unsigned __int8 v15; // r10
  unsigned __int8 v16; // di
  __int64 v17; // r8
  unsigned __int8 v18; // al
  unsigned __int8 v19; // di
  unsigned __int8 v20; // r9
  unsigned __int8 v21; // r10
  unsigned __int8 v22; // bl
  __int64 v23; // r8
  unsigned __int8 v24; // al
  unsigned __int8 v25; // bl
  unsigned __int8 v26; // r9
  unsigned __int8 v27; // r10
  unsigned __int8 v28; // di
  __int64 v29; // r8
  __int64 result; // rax

  *a1 = *a2;
  v2 = 8;
  a1[1] = a2[1];
  v3 = 10i64;
  a1[2] = a2[2];
  a1[3] = a2[3];
  a1[4] = a2[4];
  a1[5] = a2[5];
  a1[6] = a2[6];
  a1[7] = a2[7];
  a1[8] = a2[8];
  a1[9] = a2[9];
  a1[10] = a2[10];
  a1[11] = a2[11];
  a1[12] = a2[12];
  a1[13] = a2[13];
  a1[14] = a2[14];
  a1[15] = a2[15];
  a1[16] = a2[16];
  a1[17] = a2[17];
  a1[18] = a2[18];
  a1[19] = a2[19];
  a1[20] = a2[20];
  a1[21] = a2[21];
  a1[22] = a2[22];
  a1[23] = a2[23];
  a1[24] = a2[24];
  a1[25] = a2[25];
  a1[26] = a2[26];
  a1[27] = a2[27];
  a1[28] = a2[28];
  a1[29] = a2[29];
  a1[30] = a2[30];
  a1[31] = a2[31];
  do
  {
    v4 = 4 * v2 - 4;
    v5 = (unsigned __int8)a1[v4];
    v6 = (unsigned __int8)a1[(unsigned int)(v4 + 1)];
    v7 = (unsigned __int8)a1[(unsigned int)(v4 + 2)];
    v8 = a1[(unsigned int)(v4 + 1)];
    v9 = (unsigned __int8)a1[(unsigned int)(v4 + 3)];
    if ( (v2 & 7) != 0 )
    {
      if ( (v2 & 7) == 4 )
      {
        LOBYTE(v5) = byte_140006370[v5];
        v8 = byte_140006370[v6];
        LOBYTE(v7) = byte_140006370[v7];
        LOBYTE(v9) = byte_140006370[v9];
      }
    }
    else
    {
      v8 = byte_140006370[v7];
      LOBYTE(v7) = byte_140006370[v9];
      LOBYTE(v9) = byte_140006370[v5];
      LOBYTE(v5) = byte_140006370[v6] ^ byte_140006570[(v3 - 2) >> 3];
    }
    v10 = 4 * v2 - 32;
    v11 = a1[v10] ^ v5;
    v12 = 4 * v2;
    a1[v12] = v11;
    v13 = a1[(unsigned int)(v10 + 1)] ^ v8;
    a1[(unsigned int)(v12 + 1)] = v13;
    v14 = a1[(unsigned int)(v10 + 2)] ^ v7;
    a1[(unsigned int)(v12 + 2)] = v14;
    v15 = a1[(unsigned int)(v10 + 3)] ^ v9;
    a1[(unsigned int)(v12 + 3)] = v15;
    if ( (((_BYTE)v2 + 1) & 7) != 0 )
    {
      v16 = v13;
      if ( (((_BYTE)v2 + 1) & 7) == 4 )
      {
        v16 = byte_140006370[v13];
        v11 = byte_140006370[v11];
        v14 = byte_140006370[v14];
        v15 = byte_140006370[v15];
      }
    }
    else
    {
      v16 = byte_140006370[v14];
      v14 = byte_140006370[v15];
      v15 = byte_140006370[v11];
      v11 = byte_140006370[v13] ^ byte_140006570[(v3 - 1) >> 3];
    }
    v17 = 4 * v2 - 28;
    v18 = a1[v17] ^ v11;
    a1[(unsigned int)(v12 + 4)] = v18;
    v19 = a1[(unsigned int)(v17 + 1)] ^ v16;
    a1[(unsigned int)(v12 + 5)] = v19;
    v20 = a1[(unsigned int)(v17 + 2)] ^ v14;
    a1[(unsigned int)(v12 + 6)] = v20;
    v21 = a1[(unsigned int)(v17 + 3)] ^ v15;
    a1[(unsigned int)(v12 + 7)] = v21;
    if ( (((_BYTE)v2 + 2) & 7) != 0 )
    {
      v22 = v19;
      if ( (((_BYTE)v2 + 2) & 7) == 4 )
      {
        v22 = byte_140006370[v19];
        v18 = byte_140006370[v18];
        v20 = byte_140006370[v20];
        v21 = byte_140006370[v21];
      }
    }
    else
    {
      v22 = byte_140006370[v20];
      v20 = byte_140006370[v21];
      v21 = byte_140006370[v18];
      v18 = byte_140006370[v19] ^ byte_140006570[v3 >> 3];
    }
    v23 = 4 * v2 - 24;
    v24 = a1[v23] ^ v18;
    a1[4 * v2 + 8] = v24;
    v25 = a1[(unsigned int)(v23 + 1)] ^ v22;
    a1[(unsigned int)(v12 + 9)] = v25;
    v26 = a1[(unsigned int)(v23 + 2)] ^ v20;
    a1[(unsigned int)(v12 + 10)] = v26;
    v27 = a1[(unsigned int)(v23 + 3)] ^ v21;
    a1[(unsigned int)(v12 + 11)] = v27;
    if ( (((_BYTE)v2 + 3) & 7) != 0 )
    {
      v28 = v25;
      if ( (((_BYTE)v2 + 3) & 7) == 4 )
      {
        v28 = byte_140006370[v25];
        v24 = byte_140006370[v24];
        v26 = byte_140006370[v26];
        v27 = byte_140006370[v27];
      }
    }
    else
    {
      v28 = byte_140006370[v26];
      v26 = byte_140006370[v27];
      v27 = byte_140006370[v24];
      v24 = byte_140006370[v25] ^ byte_140006570[(v3 + 1) >> 3];
    }
    v29 = 4 * v2 - 20;
    v3 += 4i64;
    a1[4 * v2 + 12] = a1[v29] ^ v24;
    v2 += 4;
    a1[(unsigned int)(v12 + 13)] = a1[(unsigned int)(v29 + 1)] ^ v28;
    a1[(unsigned int)(v12 + 14)] = a1[(unsigned int)(v29 + 2)] ^ v26;
    result = (unsigned int)(v12 + 15);
    a1[result] = a1[(unsigned int)(v29 + 3)] ^ v27;
  }
  while ( v2 < 0x3C );
  return result;
}


// --- Function: sub_140001620 ---
char __fastcall sub_140001620(__int64 a1)
{
  char *v1; // rbp
  unsigned __int8 v2; // cl
  unsigned __int8 v3; // dl
  __int16 v4; // kr00_2
  unsigned __int8 v5; // si
  char v6; // r14
  unsigned __int8 v7; // bl
  __int16 v8; // kr02_2
  unsigned __int8 v9; // r9
  char v10; // r12
  unsigned __int8 v11; // r10
  char v12; // bp
  char v13; // al
  unsigned __int8 v14; // r8
  unsigned __int8 v15; // cl
  char v16; // r15
  unsigned __int8 v17; // al
  char v18; // di
  char v19; // r10
  char v20; // cl
  char v21; // r9
  char v22; // cl
  char result; // al
  bool v24; // zf
  unsigned __int8 v25; // [rsp+0h] [rbp-68h]
  char v26; // [rsp+1h] [rbp-67h]
  char v27; // [rsp+8h] [rbp-60h]
  char v28; // [rsp+10h] [rbp-58h]
  _BYTE *v29; // [rsp+18h] [rbp-50h]
  __int64 v30; // [rsp+20h] [rbp-48h]
  unsigned __int8 v31; // [rsp+80h] [rbp+18h]
  char v32; // [rsp+88h] [rbp+20h]

  v1 = (char *)(a1 + 2);
  v30 = 4i64;
  v29 = (_BYTE *)(a1 + 2);
  do
  {
    v2 = v1[1];
    v25 = *(v1 - 2);
    v31 = *(v1 - 1);
    v32 = *v1;
    v3 = (27 * (v25 >> 7)) ^ (2 * v25);
    v27 = 27 * (v25 >> 7);
    v4 = 2 * v3;
    v5 = (27 * HIBYTE(v4)) ^ v4;
    v6 = 27 * (v31 >> 7);
    v7 = v6 ^ (2 * v31);
    v8 = 2 * v7;
    v9 = (27 * HIBYTE(v8)) ^ v8;
    v10 = 27 * ((unsigned __int8)*v1 >> 7);
    v11 = v10 ^ (2 * *v1);
    v12 = 27 * (v11 >> 7);
    v13 = v2 >> 7;
    v14 = v12 ^ (2 * v11);
    v15 = (27 * (v2 >> 7)) ^ (2 * v2);
    v28 = 27 * v13;
    v16 = 27 * (v15 >> 7);
    v17 = v16 ^ (2 * v15);
    v18 = 27 * (v17 >> 7);
    v26 = v5 ^ v9 ^ v14 ^ v17 ^ v3 ^ v11;
    v19 = 27 * (v9 >> 7);
    v20 = v9 ^ v14 ^ v15 ^ v17;
    v21 = v29[1];
    v22 = v5 ^ v7 ^ v20;
    *(v29 - 2) = v31 ^ v32 ^ v21 ^ v27 ^ (27 * HIBYTE(v4)) ^ v6 ^ v12 ^ v18 ^ (27 * (v14 >> 7)) ^ v19 ^ (27 * (v5 >> 7)) ^ (2 * (v25 ^ v31 ^ v26));
    *(v29 - 1) = v25 ^ v32 ^ v21 ^ v6 ^ (27 * HIBYTE(v8)) ^ v10 ^ v16 ^ v18 ^ (27 * (v14 >> 7)) ^ v19 ^ (27 * (v5 >> 7)) ^ (2 * (v31 ^ v32 ^ v22));
    result = v25 ^ v31 ^ v21 ^ (27 * HIBYTE(v4)) ^ v10 ^ v12 ^ v28 ^ v18 ^ (27 * (v14 >> 7)) ^ v19 ^ (27 * (v5 >> 7)) ^ (2 * (v32 ^ v21 ^ v26));
    *v29 = result;
    v29[1] = v25 ^ v31 ^ v32 ^ v27 ^ (27 * HIBYTE(v8)) ^ v28 ^ v16 ^ v18 ^ (27 * (v14 >> 7)) ^ v19 ^ (27 * (v5 >> 7)) ^ (2 * (v25 ^ v21 ^ v22));
    v1 = v29 + 4;
    v24 = v30-- == 1;
    v29 += 4;
  }
  while ( !v24 );
  return result;
}


// --- Function: sub_1400018B0 ---
_BYTE *__fastcall sub_1400018B0(_BYTE *a1, __int64 a2)
{
  _BYTE *v4; // r8
  __int64 v5; // r11
  __int64 v6; // r9
  unsigned __int8 i; // di
  unsigned __int8 *v8; // r8
  char v9; // cl
  __int64 v10; // r9
  char v11; // al
  char v12; // cl
  char v13; // al
  char v14; // cl
  char v15; // al
  char v16; // cl
  unsigned __int8 *v17; // rcx
  __int64 v18; // rdx
  __int64 v19; // rax
  _BYTE *result; // rax
  __int64 v21; // r9
  __int64 v22; // rdx

  v4 = a1;
  v5 = 4i64;
  do
  {
    v6 = 4i64;
    do
    {
      *v4 ^= v4[a2 - (_QWORD)a1 + 224];
      ++v4;
      --v6;
    }
    while ( v6 );
    --v5;
  }
  while ( v5 );
  for ( i = 13; ; --i )
  {
    v8 = a1;
    v9 = a1[13];
    v10 = 4i64;
    a1[13] = a1[9];
    a1[9] = a1[5];
    a1[5] = a1[1];
    v11 = a1[10];
    a1[1] = v9;
    v12 = a1[2];
    a1[2] = v11;
    v13 = a1[14];
    a1[10] = v12;
    v14 = a1[6];
    a1[6] = v13;
    v15 = a1[7];
    a1[14] = v14;
    v16 = a1[3];
    a1[3] = v15;
    a1[7] = a1[11];
    a1[11] = a1[15];
    a1[15] = v16;
    do
    {
      v17 = v8;
      v18 = 4i64;
      do
      {
        v19 = *v17;
        v17 += 4;
        *(v17 - 4) = byte_140006470[v19];
        --v18;
      }
      while ( v18 );
      ++v8;
      --v10;
    }
    while ( v10 );
    result = a1;
    v21 = 4i64;
    do
    {
      v22 = 4i64;
      do
      {
        *result ^= result[a2 + 16i64 * i - (_QWORD)a1];
        ++result;
        --v22;
      }
      while ( v22 );
      --v21;
    }
    while ( v21 );
    if ( !i )
      break;
    sub_140001620((__int64)a1);
  }
  return result;
}


// --- Function: sub_140001A30 ---
__int64 __fastcall sub_140001A30(int a1, __int64 i)
{
  int v2; // ebx
  __int64 v3; // rcx
  struct _LIST_ENTRY *v4; // rsi
  struct _LIST_ENTRY *p_InMemoryOrderModuleList; // r13
  struct _LIST_ENTRY *v6; // r14
  struct _LIST_ENTRY *v7; // rbp
  _DWORD *v8; // r15
  __int64 v9; // r9
  __int64 v10; // r8
  __int64 v11; // r10
  int v12; // er11
  unsigned int v13; // eax
  __int64 v14; // r12
  char *v15; // rcx
  char v16; // al
  _BYTE *j; // rcx
  struct _LIST_ENTRY *Flink; // rax
  unsigned int v19; // edi
  unsigned __int64 v20; // rbx
  char *v21; // rcx
  char v22; // al
  __int64 v24; // rax
  __int64 v25; // [rsp+20h] [rbp-A8h]
  int v26; // [rsp+28h] [rbp-A0h]
  __int64 v28; // [rsp+30h] [rbp-98h]
  __int64 v29; // [rsp+38h] [rbp-90h]
  __int64 v30; // [rsp+40h] [rbp-88h]
  __int128 v31[4]; // [rsp+50h] [rbp-78h] BYREF

  v26 = i;
  v2 = a1;
  v30 = 0i64;
  v3 = 0i64;
  v4 = 0i64;
  p_InMemoryOrderModuleList = 0i64;
  v6 = 0i64;
  v7 = 0i64;
  v8 = 0i64;
  v9 = 0i64;
  v10 = 2243890481i64;
  v11 = 0i64;
  v12 = i;
  v13 = 1388423799;
  memset(v31, 0, sizeof(v31));
LABEL_2:
  v14 = 0i64;
  v29 = v11;
  v25 = v3;
  v28 = v9;
  while ( 1 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        while ( v13 > 0x73D8A412 )
        {
          if ( v13 == -2051076815 )
          {
            if ( v6 == p_InMemoryOrderModuleList )
            {
              v13 = -1632379639;
            }
            else
            {
              v7 = v6 - 1;
              v13 = 1943577618;
            }
          }
          else
          {
            if ( v13 != -1848794567 )
              return 0i64;
            v8 = (_DWORD *)((char *)v4 + *(int *)((char *)&v4[8].Blink + SHIDWORD(v4[3].Blink)));
            v24 = (int)v8[8];
            if ( (_DWORD)v24 )
            {
              v3 = (__int64)v4 + v24;
              v9 = (__int64)v4 + (int)v8[9];
              v11 = (__int64)v4 + (int)v8[7];
              v13 = 176042452;
              goto LABEL_2;
            }
            v13 = -1632379639;
          }
        }
        if ( v13 != 1943577618 )
          break;
        if ( LOWORD(v7[5].Blink) < 0x3Fu )
        {
          Flink = v7[6].Flink;
          v19 = 0;
          v20 = 0i64;
          if ( LOWORD(Flink->Flink) )
          {
            do
            {
              if ( v19 >= 0x3F )
                break;
              *((_BYTE *)v31 + v20) = toupper(*((char *)&Flink->Flink + 2 * v20));
              ++v19;
              Flink = v7[6].Flink;
              ++v20;
            }
            while ( *((_WORD *)&Flink->Flink + v20) );
            if ( v20 >= 0x40 )
            {
              sub_14000465C(v3, i, v10);
              JUMPOUT(0x140001D03i64);
            }
            v9 = v28;
            v10 = 2243890481i64;
            v11 = v29;
            v12 = v26;
          }
          *((_BYTE *)v31 + v20) = 0;
          v21 = (char *)v31 + 1;
          v22 = v31[0];
          for ( i = 2166136261i64; v22; v22 = *(v21 - 1) )
          {
            ++v21;
            i = 16777619 * ((unsigned int)i ^ v22);
          }
          if ( (_DWORD)i == v12 )
            v4 = v7[3].Flink;
          else
            v6 = v6->Flink;
          v3 = v25;
          v13 = -1848794567;
          v2 = a1;
          if ( (_DWORD)i != v12 )
            v13 = -2051076815;
        }
        else
        {
          v6 = v6->Flink;
          v13 = -2051076815;
        }
      }
      if ( v13 != 176042452 )
        break;
      if ( (unsigned int)v14 < v8[6] )
      {
        i = 2166136261i64;
        v15 = (char *)v4 + *(int *)(v3 + 4 * v14);
        if ( v15 )
        {
          v16 = *v15;
          for ( j = v15 + 1; v16; v16 = *(j - 1) )
          {
            ++j;
            i = 16777619 * ((unsigned int)i ^ v16);
          }
        }
        v3 = v25;
        v10 = 2243890481i64;
        if ( (_DWORD)i == v2 )
        {
          v13 = 1239085347;
          i = (__int64)v4 + *(int *)(v11 + 4i64 * *(unsigned __int16 *)(v9 + 2 * v14));
          v30 = i;
        }
        else
        {
          v14 = (unsigned int)(v14 + 1);
          v13 = 176042452;
        }
      }
      else
      {
        v13 = -1632379639;
      }
    }
    if ( v13 == 1239085347 )
      return v30;
    v13 = -2051076815;
    v3 = v25;
    p_InMemoryOrderModuleList = &NtCurrentTeb()->ProcessEnvironmentBlock->Ldr->InMemoryOrderModuleList;
    v6 = p_InMemoryOrderModuleList->Flink;
  }
}


// --- Function: sub_140001D10 ---
__int64 __fastcall sub_140001D10(__int64 a1, __int64 a2)
{
  if ( dword_140158E50 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E50);
    if ( dword_140158E50 == -1 )
    {
      qword_140158E10 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(1404176143, 701355107i64);
      Init_thread_footer(&dword_140158E50);
    }
  }
  return qword_140158E10(a2);
}


// --- Function: sub_140001D80 ---
__int64 __fastcall sub_140001D80(__int64 a1, __int64 a2)
{
  if ( dword_140158DC0 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158DC0);
    if ( dword_140158DC0 == -1 )
    {
      qword_140158DD0 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(-1421490706, 701355107i64);
      Init_thread_footer(&dword_140158DC0);
    }
  }
  return qword_140158DD0(a2);
}


// --- Function: sub_140001DF0 ---
__int64 __fastcall sub_140001DF0(__int64 a1, __int64 a2, __int64 a3)
{
  if ( dword_140158DC4 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158DC4);
    if ( dword_140158DC4 == -1 )
    {
      qword_140158EC8 = (__int64 (__fastcall *)(_QWORD, _QWORD))sub_140001A30(-118204635, 701355107i64);
      Init_thread_footer(&dword_140158DC4);
    }
  }
  return qword_140158EC8(a2, a3);
}


// --- Function: sub_140001E70 ---
__int64 __fastcall sub_140001E70(__int64 a1, __int64 a2, __int64 a3, unsigned int a4, unsigned int a5)
{
  if ( dword_140158DFC > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158DFC);
    if ( dword_140158DFC == -1 )
    {
      qword_140158D90 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(52974849, 701355107i64);
      Init_thread_footer(&dword_140158DFC);
    }
  }
  return qword_140158D90(a2, a3, a4, a5);
}


// --- Function: sub_140001F00 ---
__int64 __fastcall sub_140001F00(__int64 a1, __int64 a2, __int64 a3, unsigned int a4)
{
  if ( dword_140158D7C > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158D7C);
    if ( dword_140158D7C == -1 )
    {
      qword_140158DA0 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD))sub_140001A30(-1711552963, 701355107i64);
      Init_thread_footer(&dword_140158D7C);
    }
  }
  return qword_140158DA0(a2, a3, a4);
}


// --- Function: sub_140001F90 ---
__int64 __fastcall sub_140001F90(__int64 a1, __int64 a2, __int64 a3)
{
  if ( dword_140158E88 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E88);
    if ( dword_140158E88 == -1 )
    {
      qword_140158E38 = (__int64 (__fastcall *)(_QWORD, _QWORD))sub_140001A30(-1328968621, 701355107i64);
      Init_thread_footer(&dword_140158E88);
    }
  }
  return qword_140158E38(a2, a3);
}


// --- Function: sub_140002010 ---
__int64 __fastcall sub_140002010(__int64 a1, __int64 a2, unsigned int a3)
{
  if ( dword_140158E68 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E68);
    if ( dword_140158E68 == -1 )
    {
      qword_140158DD8 = (__int64 (__fastcall *)(_QWORD, _QWORD))sub_140001A30(1875418247, 701355107i64);
      Init_thread_footer(&dword_140158E68);
    }
  }
  return qword_140158DD8(a2, a3);
}


// --- Function: sub_140002090 ---
__int64 __fastcall sub_140002090(__int64 a1, __int64 a2, __int64 a3, unsigned int a4)
{
  if ( dword_140158E78 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E78);
    if ( dword_140158E78 == -1 )
    {
      qword_140158EC0 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD))sub_140001A30(1885947561, 701355107i64);
      Init_thread_footer(&dword_140158E78);
    }
  }
  return qword_140158EC0(a2, a3, a4);
}


// --- Function: sub_140002120 ---
__int64 __fastcall sub_140002120(__int64 a1, __int64 a2, unsigned int a3, __int64 a4)
{
  if ( dword_140158EA0 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158EA0);
    if ( dword_140158EA0 == -1 )
    {
      qword_140158D68 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD))sub_140001A30(997118615, 701355107i64);
      Init_thread_footer(&dword_140158EA0);
    }
  }
  return qword_140158D68(a2, a3, a4);
}


// --- Function: sub_1400021B0 ---
__int64 sub_1400021B0()
{
  if ( dword_140158ED0 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158ED0);
    if ( dword_140158ED0 == -1 )
    {
      qword_140158E18 = (__int64 (*)(void))sub_140001A30(1347870519, 701355107i64);
      Init_thread_footer(&dword_140158ED0);
    }
  }
  return qword_140158E18();
}


// --- Function: sub_140002220 ---
__int64 __fastcall sub_140002220(
        __int64 a1,
        __int64 a2,
        unsigned int a3,
        unsigned int a4,
        __int64 a5,
        int a6,
        int a7,
        __int64 a8)
{
  if ( dword_140158E80 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E80);
    if ( dword_140158E80 == -1 )
    {
      qword_140158DC8 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _DWORD, _DWORD, _QWORD))sub_140001A30(-1110783538, 701355107i64);
      Init_thread_footer(&dword_140158E80);
    }
  }
  return qword_140158DC8(a2, a3, a4, a5, a6, a7, a8);
}


// --- Function: sub_1400022D0 ---
__int64 __fastcall sub_1400022D0(__int64 a1, __int64 a2, __int64 a3, unsigned int a4, __int64 a5, __int64 a6)
{
  if ( dword_140158DE8 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158DE8);
    if ( dword_140158DE8 == -1 )
    {
      qword_140158E40 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(
                                                                                          2131215434,
                                                                                          701355107i64);
      Init_thread_footer(&dword_140158DE8);
    }
  }
  return qword_140158E40(a2, a3, a4, a5, a6);
}


// --- Function: sub_140002370 ---
__int64 __fastcall sub_140002370(__int64 a1, __int64 a2)
{
  if ( dword_140158E74 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E74);
    if ( dword_140158E74 == -1 )
    {
      qword_140158DE0 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(-88473499, 701355107i64);
      Init_thread_footer(&dword_140158E74);
    }
  }
  return qword_140158DE0(a2);
}


// --- Function: sub_1400023E0 ---
__int64 __fastcall sub_1400023E0(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        int a6,
        int a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11)
{
  if ( dword_140158E04 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E04);
    if ( dword_140158E04 == -1 )
    {
      qword_140158DF0 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _DWORD, _DWORD, _QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(1249643017, 701355107i64);
      Init_thread_footer(&dword_140158E04);
    }
  }
  return qword_140158DF0(a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
}


// --- Function: sub_1400024C0 ---
__int64 __fastcall sub_1400024C0(__int64 a1, unsigned int a2)
{
  if ( dword_140158E08 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E08);
    if ( dword_140158E08 == -1 )
    {
      qword_140158D88 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(243334458, 701355107i64);
      Init_thread_footer(&dword_140158E08);
    }
  }
  return qword_140158D88(a2);
}


// --- Function: sub_140002530 ---
__int64 __fastcall sub_140002530(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, int a6, __int64 a7)
{
  if ( dword_140158E4C > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E4C);
    if ( dword_140158E4C == -1 )
    {
      qword_140158EB8 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _DWORD, _QWORD))sub_140001A30(
                                                                                                  1621917241,
                                                                                                  701355107i64);
      Init_thread_footer(&dword_140158E4C);
    }
  }
  return qword_140158EB8(a2, a3, a4, a5, a6, a7);
}


// --- Function: sub_1400025E0 ---
__int64 __fastcall sub_1400025E0(__int64 a1, unsigned int a2)
{
  if ( dword_140158DB0 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158DB0);
    if ( dword_140158DB0 == -1 )
    {
      qword_140158DA8 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(799419560, 701355107i64);
      Init_thread_footer(&dword_140158DB0);
    }
  }
  return qword_140158DA8(a2);
}


// --- Function: sub_140002650 ---
__int64 __fastcall sub_140002650(__int64 a1, __int64 a2, __int64 a3, unsigned int a4, __int64 a5, __int64 a6)
{
  if ( dword_140158E54 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E54);
    if ( dword_140158E54 == -1 )
    {
      qword_140158D70 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(
                                                                                          234267932,
                                                                                          902316533i64);
      Init_thread_footer(&dword_140158E54);
    }
  }
  return qword_140158D70(a2, a3, a4, (unsigned int)a5, a6);
}


// --- Function: sub_1400026F0 ---
__int64 __fastcall sub_1400026F0(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5, __int64 a6, __int64 a7)
{
  if ( dword_140158E7C > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E7C);
    if ( dword_140158E7C == -1 )
    {
      qword_140158EB0 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(
                                                                                                  -1876432004,
                                                                                                  902316533i64);
      Init_thread_footer(&dword_140158E7C);
    }
  }
  return qword_140158EB0(a2, a3, a4, a5, a6, a7);
}


// --- Function: sub_1400027A0 ---
__int64 __fastcall sub_1400027A0(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        unsigned int a4,
        unsigned int a5,
        __int64 a6,
        int a7)
{
  if ( dword_140158E30 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E30);
    if ( dword_140158E30 == -1 )
    {
      qword_140158E20 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _QWORD, _DWORD))sub_140001A30(
                                                                                                  -632220708,
                                                                                                  902316533i64);
      Init_thread_footer(&dword_140158E30);
    }
  }
  return qword_140158E20(a2, a3, a4, a5, a6, a7);
}


// --- Function: sub_140002850 ---
__int64 __fastcall sub_140002850(__int64 a1, __int64 a2)
{
  if ( dword_140158D78 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158D78);
    if ( dword_140158D78 == -1 )
    {
      qword_140158E98 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(306320714, 902316533i64);
      Init_thread_footer(&dword_140158D78);
    }
  }
  return qword_140158E98(a2);
}


// --- Function: sub_1400028C0 ---
__int64 __fastcall sub_1400028C0(__int64 a1, __int64 a2, unsigned int a3, __int64 a4, __int64 a5, __int64 a6)
{
  if ( dword_140158E6C > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E6C);
    if ( dword_140158E6C == -1 )
    {
      qword_140158D80 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(
                                                                                          -395762896,
                                                                                          495581494i64);
      Init_thread_footer(&dword_140158E6C);
    }
  }
  return qword_140158D80(a2, a3, a4, (unsigned int)a5, a6);
}


// --- Function: sub_140002960 ---
__int64 __fastcall sub_140002960(__int64 a1, __int64 a2, __int64 a3, __int64 a4, unsigned int a5)
{
  if ( dword_140158E00 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E00);
    if ( dword_140158E00 == -1 )
    {
      qword_140158E90 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(598309348, 442025017i64);
      Init_thread_footer(&dword_140158E00);
    }
  }
  return qword_140158E90(a2, a3, a4, a5);
}


// --- Function: sub_1400029F0 ---
__int64 sub_1400029F0(__int64 a1, __int64 a2, __int64 a3, __int64 a4, ...)
{
  va_list va; // [rsp+60h] [rbp+28h] BYREF

  va_start(va, a4);
  if ( dword_140158DF8 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158DF8);
    if ( dword_140158DF8 == -1 )
    {
      qword_140158DB8 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(-1539817741, 501136230i64);
      Init_thread_footer(&dword_140158DF8);
    }
  }
  if ( qword_140158DB8 )
    return qword_140158DB8(a2, a3, a4, va);
  else
    return 0xFFFFFFFFi64;
}


// --- Function: sub_140002A90 ---
__int64 __fastcall sub_140002A90(__int64 a1, __int64 a2)
{
  if ( dword_140158E70 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E70);
    if ( dword_140158E70 == -1 )
    {
      qword_140158E60 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(1435248461, 501136230i64);
      Init_thread_footer(&dword_140158E70);
    }
  }
  return qword_140158E60(a2);
}


// --- Function: sub_140002B00 ---
__int64 __fastcall sub_140002B00(__int64 a1, __int64 a2)
{
  if ( dword_140158E48 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E48);
    if ( dword_140158E48 == -1 )
    {
      qword_140158D98 = (__int64 (__fastcall *)(_QWORD))sub_140001A30(-1716261157, 501136230i64);
      Init_thread_footer(&dword_140158E48);
    }
  }
  return qword_140158D98(a2);
}


// --- Function: sub_140002B70 ---
__int64 __fastcall sub_140002B70(__int64 a1, __int64 a2, __int64 a3)
{
  if ( dword_140158E84 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E84);
    if ( dword_140158E84 == -1 )
    {
      qword_140158EA8 = (__int64 (__fastcall *)(_QWORD, _QWORD))sub_140001A30(-995521636, 501136230i64);
      Init_thread_footer(&dword_140158E84);
    }
  }
  return qword_140158EA8(a2, a3);
}


// --- Function: sub_140002BF0 ---
__int64 __fastcall sub_140002BF0(__int64 a1, unsigned int a2, __int64 a3, unsigned int a4, __int64 a5)
{
  if ( dword_140158E58 > *(_DWORD *)(*(_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + 4i64) )
  {
    sub_1400044DC(&dword_140158E58);
    if ( dword_140158E58 == -1 )
    {
      qword_140158E28 = (__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD))sub_140001A30(2051249994, 341012667i64);
      Init_thread_footer(&dword_140158E58);
    }
  }
  return qword_140158E28(a2, a3, a4, a5);
}


// --- Function: sub_140002CB0 ---
__int64 *__fastcall sub_140002CB0(__int64 a1)
{
  __int64 *v1; // rax
  unsigned __int64 v2; // r9
  unsigned __int64 v3; // rdx
  unsigned __int64 v4; // rdx
  char *v6; // r8

  if ( a1 )
  {
    v1 = (__int64 *)qword_140158D60;
    if ( !qword_140158D60 )
    {
      v1 = &qword_140058D60;
      qword_140058D60 = 1048544i64;
      qword_140158D60 = (__int64)&qword_140058D60;
      byte_140058D68 = 1;
      qword_140058D70 = 0i64;
      dword_140058D78 = -559038737;
    }
    v2 = (a1 + 7) & 0xFFFFFFFFFFFFFFF8ui64;
    if ( v1 )
    {
      do
      {
        if ( v1 < &qword_140058D60 )
          break;
        if ( v1 + 4 > &qword_140158D60 )
          break;
        v3 = *v1;
        if ( *v1 > (unsigned __int64)(&unk_140158D40 - (_UNKNOWN *)v1) || *((_DWORD *)v1 + 6) != -559038737 )
          break;
        if ( *((_BYTE *)v1 + 8) && v3 >= v2 )
        {
          if ( v3 >= v2 + 40 )
          {
            v6 = (char *)v1 + v2 + 32;
            if ( v6 + 32 <= (char *)&qword_140158D60 )
            {
              v6[8] = 1;
              *(_QWORD *)v6 = v3 - v2 - 32;
              *((_QWORD *)v6 + 2) = v1[2];
              *((_DWORD *)v6 + 6) = -559038737;
              *v1 = v2;
              v1[2] = (__int64)v6;
            }
          }
          *((_BYTE *)v1 + 8) = 0;
          *((_DWORD *)v1 + 6) = -559038737;
          return v1 + 4;
        }
        v4 = v1[2];
        v1 = (__int64 *)v4;
      }
      while ( v4
           && v4 >= (unsigned __int64)&qword_140058D60
           && v4 + 32 <= (unsigned __int64)&qword_140158D60
           && *(_QWORD *)v4 <= (unsigned __int64)&unk_140158D40 - v4
           && *(_DWORD *)(v4 + 24) == -559038737 );
    }
  }
  return 0i64;
}


// --- Function: sub_140002DD0 ---
void __fastcall sub_140002DD0(unsigned __int64 a1)
{
  unsigned __int64 v2; // r8
  __int64 v3; // r9
  unsigned __int64 v4; // rcx
  unsigned __int64 v5; // rax
  __int64 v6; // rdx

  if ( a1 )
  {
    v2 = a1 - 32;
    if ( a1 != 32 && v2 >= (unsigned __int64)&qword_140058D60 && a1 <= (unsigned __int64)&qword_140158D60 )
    {
      v3 = *(_QWORD *)v2;
      if ( *(_QWORD *)v2 <= (unsigned __int64)&unk_140158D40 - v2 && *(_DWORD *)(v2 + 24) == -559038737 )
      {
        v4 = *(_QWORD *)(v2 + 16);
        *(_BYTE *)(v2 + 8) = 1;
        *(_DWORD *)(v2 + 24) = -559038737;
        if ( v4
          && v4 >= (unsigned __int64)&qword_140058D60
          && v4 + 32 <= (unsigned __int64)&qword_140158D60
          && *(_QWORD *)v4 <= (unsigned __int64)&unk_140158D40 - v4
          && *(_DWORD *)(v4 + 24) == -559038737
          && *(_BYTE *)(v4 + 8)
          && v4 == v3 + a1 )
        {
          *(_QWORD *)v2 = *(_QWORD *)v4 + v3 + 32;
          *(_QWORD *)(v2 + 16) = *(_QWORD *)(v4 + 16);
        }
        v5 = qword_140158D60;
        if ( qword_140158D60 )
        {
          do
          {
            if ( v5 == v2 )
              break;
            if ( v5 < (unsigned __int64)&qword_140058D60 )
              break;
            if ( v5 + 32 > (unsigned __int64)&qword_140158D60 )
              break;
            v6 = *(_QWORD *)v5;
            if ( *(_QWORD *)v5 > (unsigned __int64)&unk_140158D40 - v5 || *(_DWORD *)(v5 + 24) != -559038737 )
              break;
            if ( v6 + v5 + 32 == v2 && *(_BYTE *)(v5 + 8) )
            {
              *(_QWORD *)v5 = *(_QWORD *)v2 + 32i64 + v6;
              *(_QWORD *)(v5 + 16) = *(_QWORD *)(v2 + 16);
              return;
            }
            v5 = *(_QWORD *)(v5 + 16);
          }
          while ( v5 );
        }
      }
    }
  }
}


// --- Function: sub_140002F20 ---
__int64 __fastcall sub_140002F20(__int64 a1, __int64 a2, __int64 a3, __int64 a4, __int64 a5)
{
  __int64 v7; // rbp
  unsigned __int16 v8; // di
  int v9; // esi
  __int64 v10; // r14
  int v11; // eax

  v7 = 0i64;
  v8 = 0;
  v9 = 0;
  v10 = 0i64;
  v11 = 1381185741;
  while ( 1 )
  {
    while ( v11 == -1556739620 )
    {
      v11 = 1419288984;
      if ( v9 >= v8 )
        v11 = 1149314177;
    }
    if ( v11 == 1149314177 )
      break;
    if ( v11 == 1381185741 )
    {
      v11 = -1556739620;
      v8 = *(_WORD *)(a5 + 6);
      v7 = a5 + *(unsigned __int16 *)(a5 + 20) + 24i64;
    }
    else
    {
      memcpy(
        (void *)(a1 + *(unsigned int *)(v10 + v7 + 12)),
        (const void *)(a3 + *(unsigned int *)(v10 + v7 + 20)),
        *(unsigned int *)(v10 + v7 + 16));
      ++v9;
      v11 = -1556739620;
      v10 += 40i64;
    }
  }
  return 0i64;
}


// --- Function: sub_140002FF0 ---
__int64 __fastcall sub_140002FF0(__int64 a1, __int64 a2, __int64 a3)
{
  unsigned int *v3; // r10
  __int64 v4; // r11
  unsigned int v5; // er14
  unsigned int v6; // edi
  __int64 v7; // rdx
  unsigned int *v8; // r15
  __int64 v9; // r12
  int v12; // eax
  unsigned int v13; // ebx
  __int64 v14; // rax
  __int64 v15; // rax
  unsigned __int16 v16; // cx
  int v17; // er8
  _QWORD *v18; // r9
  int v19; // er8
  int v20; // er8
  int v21; // er8

  v3 = 0i64;
  v4 = 0i64;
  v5 = 0;
  v6 = 0;
  v7 = 0i64;
  v8 = 0i64;
  v9 = 0i64;
  v12 = -850218743;
  v13 = 7;
  while ( 1 )
  {
    while ( v12 <= 343729477 )
    {
      switch ( v12 )
      {
        case 343729477:
          return v13;
        case -850218743:
          v13 = 0;
          if ( *(_DWORD *)(a3 + 180) && (v15 = *(unsigned int *)(a3 + 176), (_DWORD)v15) )
          {
            v3 = (unsigned int *)(v15 + a1);
            v4 = a1 - *(_QWORD *)(a3 + 48);
            v5 = *(_DWORD *)(a3 + 180);
            v6 = 0;
            v12 = 12130670;
          }
          else
          {
LABEL_9:
            v12 = 628921763;
          }
          break;
        case -92368081:
          v14 = v3[1];
          v6 += v14;
          v3 = (unsigned int *)((char *)v3 + v14);
          v12 = 12130670;
          break;
        default:
          if ( v6 >= v5 || !v3[1] )
            goto LABEL_9;
          v9 = *v3;
          v8 = v3 + 2;
          v7 = 0i64;
          v12 = 667290675;
          break;
      }
    }
    if ( v12 == 628921763 )
      return 0i64;
    if ( (unsigned int)v7 < ((unsigned __int64)v3[1] - 8) >> 1 )
    {
      v16 = *((_WORD *)v8 + v7);
      v17 = v16 >> 12;
      v18 = (_QWORD *)(a1 + v9 + (v16 & 0xFFF));
      if ( v17 )
      {
        v19 = v17 - 1;
        if ( v19 )
        {
          v20 = v19 - 1;
          if ( v20 )
          {
            v21 = v20 - 1;
            if ( v21 )
            {
              if ( v21 == 7 )
              {
                *v18 += v4;
              }
              else
              {
                v13 = 6;
                v12 = 343729477;
              }
              v7 = (unsigned int)(v7 + 1);
            }
            else
            {
              *(_DWORD *)v18 += v4;
              v7 = (unsigned int)(v7 + 1);
            }
          }
          else
          {
            *(_WORD *)v18 += v4;
            v7 = (unsigned int)(v7 + 1);
          }
        }
        else
        {
          *(_WORD *)v18 += WORD1(v4);
          v7 = (unsigned int)(v7 + 1);
        }
      }
      else
      {
        v7 = (unsigned int)(v7 + 1);
      }
    }
    else
    {
      v12 = -92368081;
    }
  }
}


// --- Function: sub_1400031A0 ---
__int64 __fastcall sub_1400031A0(__int64 a1, __int64 a2, __int64 a3)
{
  unsigned int *v4; // rbx
  __int64 v5; // r13
  __int64 v6; // r14
  __int64 v7; // r15
  unsigned int v8; // esi
  int v9; // eax
  __int64 v10; // rdi
  __int64 v11; // rax
  __int64 v12; // r8
  __int64 v13; // rax
  __int64 v14; // rdx
  unsigned int *v15; // rcx
  __int64 v16; // rax
  __int64 v18; // [rsp+60h] [rbp+18h]

  v18 = a3;
  v4 = 0i64;
  v5 = 0i64;
  v6 = 0i64;
  v7 = 0i64;
  v8 = 0;
  v9 = -1168741134;
  while ( 1 )
  {
    while ( v9 <= 947284174 )
    {
      switch ( v9 )
      {
        case 947284174:
          return 4i64;
        case -1168741134:
          v4 = (unsigned int *)(a1 + *(unsigned int *)(a3 + 144));
          v9 = 1517142803;
          break;
        case 338764254:
          v14 = *(_QWORD *)(v6 + 8i64 * v8);
          v9 = 1517142803;
          if ( v14 )
            v9 = 459097823;
          v15 = v4 + 5;
          if ( v14 )
            v15 = v4;
          v4 = v15;
          break;
        default:
          v10 = 8i64 * v8;
          v11 = *(_QWORD *)(v10 + v6);
          if ( v11 >= 0 )
            v12 = v11 + a1 + 2;
          else
            v12 = (unsigned __int16)v11;
          v13 = (*(__int64 (__fastcall **)(__int64, __int64, __int64))(*(_QWORD *)qword_140058D58 + 16i64))(
                  qword_140058D58,
                  v5,
                  v12);
          *(_QWORD *)(v10 + v7) = v13;
          if ( v13 )
          {
            a3 = v18;
            ++v8;
            v9 = 338764254;
          }
          else
          {
            (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 8i64))(qword_140058D58, v5);
            a3 = v18;
            v9 = 947284174;
          }
          break;
      }
    }
    if ( v9 != 1517142803 )
      break;
    if ( *v4 )
    {
      v16 = (**(__int64 (__fastcall ***)(__int64, __int64))qword_140058D58)(qword_140058D58, a1 + v4[3]);
      a3 = v18;
      v5 = v16;
      if ( v16 )
      {
        v8 = 0;
        v6 = a1 + *v4;
        v7 = a1 + v4[4];
        v9 = 338764254;
      }
      else
      {
        v9 = 947284174;
      }
    }
    else
    {
      v9 = 1907863595;
    }
  }
  return 0i64;
}


// --- Function: sub_140003340 ---
__int64 __fastcall sub_140003340(__int64 a1, __int64 a2, __int64 a3)
{
  void (*v3)(void); // rbx
  int v6; // eax
  int v7; // ecx
  void (*v9)(void); // [rsp+58h] [rbp+20h]

  v3 = v9;
  v6 = 1510608336;
  while ( v6 != -907386464 )
  {
    switch ( v6 )
    {
      case -43370714:
        v3();
        v6 = 2017253700;
        break;
      case 1321096917:
        if ( ((unsigned int (__fastcall *)(__int64, __int64, _QWORD))v3)(a1, 1i64, 0i64) )
        {
          v7 = ((__int64 (__fastcall *)(__int64, __int64, _QWORD))v3)(a1, 2i64, 0i64);
          v6 = 2017253700;
          if ( !v7 )
            v6 = -907386464;
        }
        else
        {
          v6 = -907386464;
        }
        break;
      case 1510608336:
        v6 = -43370714;
        v3 = (void (*)(void))(a1 + *(unsigned int *)(a3 + 40));
        if ( (*(_WORD *)(a3 + 22) & 0x2000) != 0 )
          v6 = 1321096917;
        break;
      default:
        return 0i64;
    }
  }
  return 7i64;
}


// --- Function: sub_140003410 ---
__int64 __fastcall sub_140003410(char a1, void *a2, unsigned __int64 a3)
{
  unsigned __int64 v3; // rbx
  int v4; // er9
  _BYTE *i; // rax
  __int64 v8; // rbp
  unsigned __int64 v9; // rdi
  char v10[256]; // [rsp+20h] [rbp-128h] BYREF

  v3 = 0i64;
  v4 = 0;
  for ( i = &unk_1400080E0; *i != a1; i += 258 )
  {
    if ( (unsigned int)++v4 >= 0x37 )
      return 0xFFFFFFFFi64;
  }
  v8 = 258i64 * v4;
  v9 = *((unsigned __int8 *)&unk_1400080E0 + v8 + 257);
  if ( a3 < v9 )
    return 0xFFFFFFFFi64;
  sub_1400011B0(v10, byte_1400080C0);
  memcpy(a2, (char *)&unk_1400080E0 + v8 + 1, (unsigned int)v9);
  if ( v9 )
  {
    do
    {
      sub_1400018B0((_BYTE *)a2 + v3, (__int64)v10);
      v3 += 16i64;
    }
    while ( v3 < v9 );
  }
  return *((unsigned __int8 *)&unk_1400080E0 + v8 + 257);
}


// --- Function: sub_140003510 ---
__int64 sub_140003510()
{
  unsigned int v0; // ebx
  unsigned __int64 v1; // r13
  int v2; // eax
  unsigned __int64 v3; // rsi
  unsigned __int64 v4; // r15
  unsigned __int64 v5; // rdi
  int v6; // eax
  unsigned __int64 v7; // r14
  __int64 *v8; // rax
  unsigned __int64 i; // r8
  __int16 v10; // dx
  __int16 v11; // cx
  __int64 v12; // rdx
  unsigned __int64 v13; // rcx
  unsigned int *v14; // r13
  __int64 v15; // rax
  unsigned __int64 v16; // rbx
  __int64 v17; // r12
  __int64 *v18; // rax
  unsigned __int64 j; // r9
  unsigned __int64 v20; // r14
  __int64 *v21; // rax
  __int64 *v22; // r15
  __int64 *v23; // r8
  signed __int64 v24; // r9
  __int16 v25; // dx
  __int16 v26; // cx
  unsigned __int64 v27; // r14
  unsigned __int64 v28; // r13
  __int16 *v29; // r9
  __int64 *v30; // r8
  __int16 v31; // r10
  __int16 v32; // dx
  unsigned __int64 k; // rbx
  __int64 v34; // rax
  unsigned __int64 m; // rbx
  int v37[11]; // [rsp+30h] [rbp-D0h]
  char v38; // [rsp+5Ch] [rbp-A4h]
  unsigned int *v39; // [rsp+60h] [rbp-A0h]
  __int64 *v40; // [rsp+68h] [rbp-98h]
  unsigned __int64 v41; // [rsp+70h] [rbp-90h]
  __int64 v42; // [rsp+78h] [rbp-88h]
  __int64 v43[128]; // [rsp+80h] [rbp-80h]
  int v44[4]; // [rsp+480h] [rbp+380h] BYREF
  __int16 v45[128]; // [rsp+490h] [rbp+390h] BYREF

  while ( 1 )
  {
    v0 = 0x10000;
    v44[0] = 0;
    v39 = (unsigned int *)(*(__int64 (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 192i64))(
                            qword_140058D58,
                            0x10000i64);
    v1 = (unsigned __int64)v39;
    if ( !v39 )
      return 0xFFFFFFFFi64;
    while ( 1 )
    {
      v2 = (*(__int64 (__fastcall **)(__int64, __int64, unsigned __int64, _QWORD, int *))(*(_QWORD *)qword_140058D58
                                                                                        + 216i64))(
             qword_140058D58,
             5i64,
             v1,
             v0,
             v44);
      if ( v2 != -1073741820 )
        break;
      (*(void (__fastcall **)(__int64, unsigned __int64))(*(_QWORD *)qword_140058D58 + 200i64))(qword_140058D58, v1);
      if ( v44[0] )
        v0 = v44[0] + 4096;
      else
        v0 *= 2;
      v39 = (unsigned int *)(*(__int64 (__fastcall **)(__int64, _QWORD))(*(_QWORD *)qword_140058D58 + 192i64))(
                              qword_140058D58,
                              v0);
      v1 = (unsigned __int64)v39;
      if ( !v39 )
        return 0xFFFFFFFFi64;
    }
    if ( v2 < 0 )
    {
      (*(void (__fastcall **)(__int64, unsigned __int64))(*(_QWORD *)qword_140058D58 + 200i64))(qword_140058D58, v1);
      return 0xFFFFFFFFi64;
    }
    if ( !v1 )
      return 0xFFFFFFFFi64;
    v37[0] = -466329789;
    v3 = 0i64;
    v37[1] = 1569774521;
    v4 = 0i64;
    v37[2] = -950701962;
    v5 = v1;
    v37[3] = 1973274070;
    v37[4] = 1019046897;
    v37[5] = -1719731070;
    v37[6] = 674996193;
    v37[7] = 1707105883;
    v37[8] = -1971609945;
    v37[9] = -1602099477;
    v37[10] = 624995766;
    v38 = 100;
    do
    {
      if ( v3 >= 0x80 )
        break;
      v6 = sub_140003410(*((_BYTE *)v37 + v4), v45, 0x100ui64);
      if ( v6 > 0 )
      {
        v7 = 127i64;
        if ( (unsigned __int64)v6 < 0x7F )
          v7 = v6;
        v8 = sub_140002CB0(2 * v7 + 2);
        v43[v3] = (__int64)v8;
        if ( v8 )
        {
          for ( i = 0i64; i < v7; ++i )
          {
            v10 = v45[i];
            v11 = v10 + 32;
            if ( (unsigned __int16)(v10 - 65) > 0x19u )
              v11 = v45[i];
            *((_WORD *)v8 + i) = v11;
          }
          *((_WORD *)v8 + v7) = 0;
          ++v3;
        }
      }
      ++v4;
    }
    while ( v4 < 0x2D );
    v12 = v0;
    v42 = v0;
    v13 = v0 + v1;
    v41 = v13;
    if ( v1 < v13 )
    {
      v14 = v39;
      do
      {
        v15 = *((_QWORD *)v14 + 8);
        if ( v15 )
        {
          v16 = (v5 + v12 - v15) >> 1;
          if ( (unsigned __int64)*((unsigned __int16 *)v14 + 28) >> 1 < v16 )
            v16 = (unsigned __int64)*((unsigned __int16 *)v14 + 28) >> 1;
          if ( v16 )
          {
            v17 = 2 * v16;
            v18 = sub_140002CB0(2 * v16 + 2);
            v40 = v18;
            if ( v18 )
            {
              for ( j = 0i64; j < v16; ++j )
              {
                v20 = v5;
                *((_WORD *)v18 + j) = *(_WORD *)(*((_QWORD *)v14 + 8) + 2 * j);
              }
              *(_WORD *)((char *)v18 + v17) = 0;
              v21 = sub_140002CB0(v17 + 2);
              v22 = v21;
              if ( v21 )
              {
                v23 = v21;
                v24 = (char *)v40 - (char *)v21;
                do
                {
                  v25 = *(_WORD *)((char *)v23 + v24);
                  v23 = (__int64 *)((char *)v23 + 2);
                  v5 = v20;
                  v26 = v25 + 32;
                  if ( (unsigned __int16)(v25 - 65) > 0x19u )
                    v26 = v25;
                  *((_WORD *)v23 - 1) = v26;
                  --v16;
                }
                while ( v16 );
                *(_WORD *)((char *)v21 + v17) = 0;
                v27 = 0i64;
                if ( v3 )
                {
                  v28 = (unsigned __int64)v40;
                  do
                  {
                    v29 = (__int16 *)v43[v27];
                    v30 = v22;
                    if ( v29 )
                    {
                      if ( *(_WORD *)v22 )
                      {
                        do
                        {
                          v31 = *v29;
                          if ( !*v29 )
                            break;
                          v32 = *(_WORD *)v30 + 32;
                          if ( (unsigned __int16)(*(_WORD *)v30 - 65) > 0x19u )
                            v32 = *(_WORD *)v30;
                          if ( (unsigned __int16)(v31 - 65) <= 0x19u )
                            v31 += 32;
                          if ( v32 != v31 )
                            goto LABEL_51;
                          v30 = (__int64 *)((char *)v30 + 2);
                          ++v29;
                        }
                        while ( *(_WORD *)v30 );
                      }
                      if ( *(_WORD *)v30 == *v29 )
                      {
                        dword_140058D54 = 4919;
                        for ( k = 0i64; k < v3; ++k )
                          sub_140002DD0(v43[k]);
                        sub_140002DD0((unsigned __int64)v22);
                        sub_140002DD0(v28);
                        sub_140002DD0(v5);
                      }
                    }
LABEL_51:
                    ++v27;
                  }
                  while ( v27 < v3 );
                  v14 = v39;
                }
                sub_140002DD0((unsigned __int64)v22);
                sub_140002DD0((unsigned __int64)v40);
              }
              else
              {
                sub_140002DD0((unsigned __int64)v40);
              }
            }
            v12 = v42;
            v13 = v41;
          }
        }
        v34 = *v14;
        if ( !(_DWORD)v34 )
          break;
        v14 = (unsigned int *)((char *)v14 + v34);
        v39 = v14;
      }
      while ( (unsigned __int64)v14 < v13 );
    }
    for ( m = 0i64; m < v3; ++m )
      sub_140002DD0(v43[m]);
    sub_140002DD0(v5);
  }
}


// --- Function: sub_140003980 ---
void __noreturn sub_140003980()
{
  __int64 v0; // rcx
  _BYTE *v1; // rax
  unsigned int v2; // ebx
  unsigned __int64 v3; // rdi
  unsigned __int64 v4; // rbx
  __int64 v5; // rcx
  _BYTE *v6; // rax
  unsigned int v7; // ebx
  unsigned __int64 v8; // rdi
  unsigned __int64 v9; // rbx
  __int64 v10; // rdi
  unsigned __int64 i; // rbx
  __int64 v12; // rax
  __int64 v13; // [rsp+28h] [rbp-D8h]
  __int64 v14[3]; // [rsp+60h] [rbp-A0h] BYREF
  char v15[8]; // [rsp+78h] [rbp-88h] BYREF
  int v16; // [rsp+80h] [rbp-80h] BYREF
  __int128 v17; // [rsp+88h] [rbp-78h]
  __int128 v18; // [rsp+98h] [rbp-68h]
  __int128 v19; // [rsp+A8h] [rbp-58h]
  __int128 v20; // [rsp+B8h] [rbp-48h]
  __int128 v21; // [rsp+C8h] [rbp-38h]
  __int128 v22; // [rsp+D8h] [rbp-28h]
  char v23[256]; // [rsp+F0h] [rbp-10h] BYREF
  char v24[272]; // [rsp+1F0h] [rbp+F0h] BYREF
  char v25[272]; // [rsp+300h] [rbp+200h] BYREF
  char v26[272]; // [rsp+410h] [rbp+310h] BYREF
  char v27[272]; // [rsp+520h] [rbp+420h] BYREF

  while ( 1 )
  {
    (*(void (__fastcall **)(__int64, _QWORD, __int64, _QWORD, _DWORD, char *))(*(_QWORD *)qword_140058D58 + 168i64))(
      qword_140058D58,
      0i64,
      26i64,
      0i64,
      0,
      v27);
    v0 = 0i64;
    v1 = &unk_1400080E0;
    v2 = 0;
    while ( *v1 != 0xCA )
    {
      ++v2;
      ++v0;
      v1 += 258;
      if ( v2 >= 0x37 )
        goto LABEL_7;
    }
    v3 = *((unsigned __int8 *)&unk_1400080E0 + 258 * v0 + 257);
    sub_1400011B0(v23, byte_1400080C0);
    memcpy(v24, (char *)&unk_1400080E1 + 258 * (int)v2, (unsigned int)v3);
    v4 = 0i64;
    if ( (_BYTE)v3 )
    {
      do
      {
        sub_1400018B0(&v24[v4], (__int64)v23);
        v4 += 16i64;
      }
      while ( v4 < v3 );
    }
LABEL_7:
    (*(void (__fastcall **)(__int64, char *, __int64, char *, char *))(*(_QWORD *)qword_140058D58 + 184i64))(
      qword_140058D58,
      v25,
      260i64,
      v24,
      v27);
    v5 = 0i64;
    v6 = &unk_1400080E0;
    v7 = 0;
    while ( *v6 != 0xF6 )
    {
      ++v7;
      ++v5;
      v6 += 258;
      if ( v7 >= 0x37 )
        goto LABEL_13;
    }
    v8 = *((unsigned __int8 *)&unk_1400080E0 + 258 * v5 + 257);
    sub_1400011B0(v23, byte_1400080C0);
    memcpy(v24, (char *)&unk_1400080E1 + 258 * (int)v7, (unsigned int)v8);
    v9 = 0i64;
    if ( (_BYTE)v8 )
    {
      do
      {
        sub_1400018B0(&v24[v9], (__int64)v23);
        v9 += 16i64;
      }
      while ( v9 < v8 );
    }
LABEL_13:
    (*(void (__fastcall **)(__int64, char *, __int64, char *, char *))(*(_QWORD *)qword_140058D58 + 184i64))(
      qword_140058D58,
      v26,
      260i64,
      v24,
      v25);
    (*(void (__fastcall **)(__int64, char *, _QWORD))(*(_QWORD *)qword_140058D58 + 40i64))(qword_140058D58, v25, 0i64);
    if ( !dword_140058D50 )
    {
      v10 = (*(__int64 (__fastcall **)(__int64, char *, __int64, _QWORD, _QWORD, int, int, _QWORD))(*(_QWORD *)qword_140058D58
                                                                                                  + 80i64))(
              qword_140058D58,
              v26,
              0x40000000i64,
              0i64,
              0i64,
              2,
              6,
              0i64);
      sub_1400011B0(v23, byte_140047A50);
      memcpy(byte_14000B850, byte_14000B850, sizeof(byte_14000B850));
      for ( i = 0i64; i < 0x3C200; i += 16i64 )
        sub_1400018B0(&byte_14000B850[i], (__int64)v23);
      (*(void (__fastcall **)(__int64, __int64, _BYTE *, __int64, char *, _QWORD))(*(_QWORD *)qword_140058D58 + 88i64))(
        qword_140058D58,
        v10,
        byte_14000B850,
        246272i64,
        v15,
        0i64);
      (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 96i64))(qword_140058D58, v10);
      dword_140058D50 = 1;
    }
    if ( dword_140058D54 == 4919 )
    {
      v16 = 104;
      v12 = *(_QWORD *)qword_140058D58;
      LODWORD(v13) = 0;
      v17 = 0i64;
      v18 = 0i64;
      v19 = 0i64;
      v20 = 0i64;
      v21 = 0i64;
      v22 = 0i64;
      (*(void (__fastcall **)(__int64, char *, _QWORD, _QWORD, _QWORD, __int64, _DWORD, _QWORD, _QWORD, int *, __int64 *))(v12 + 104))(
        qword_140058D58,
        v26,
        0i64,
        0i64,
        0i64,
        v13,
        0,
        0i64,
        0i64,
        &v16,
        v14);
      (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 96i64))(qword_140058D58, v14[0]);
      (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 96i64))(qword_140058D58, v14[1]);
    }
  }
}


// --- Function: sub_140003CE0 ---
__int64 __fastcall sub_140003CE0(__int64 a1, int *a2, unsigned int a3, __int64 a4)
{
  unsigned int v4; // ebx
  __int64 v5; // rdi
  unsigned int v6; // er14
  void *v8; // rsi
  int v11; // eax
  int v12; // eax
  unsigned int v13; // ebx

  v4 = 0;
  v5 = 0i64;
  v6 = 0;
  v8 = 0i64;
  v11 = -1174351455;
  while ( 1 )
  {
    while ( 1 )
    {
      while ( v11 <= -1174351455 )
      {
        switch ( v11 )
        {
          case -1174351455:
            if ( a1 )
            {
              v11 = -1444003373;
            }
            else
            {
              v4 = 1;
              v11 = -1941455975;
            }
            break;
          case -2085946315:
            v4 = sub_140002FF0((__int64)v8, (__int64)a2, v5);
            v11 = 488609850;
            break;
          case -1941455975:
            return v4;
          case -1670234240:
            v12 = 705783012;
            v13 = 0;
            while ( 1 )
            {
              while ( v12 <= 64975193 )
              {
                switch ( v12 )
                {
                  case 64975193:
                    if ( v8 && a2 && v5 )
                      v12 = -1386797688;
                    else
                      v12 = 241613712;
                    break;
                  case -1826590854:
                    memcpy(v8, a2, v13);
                    v12 = 2116203887;
                    break;
                  case -1386797688:
                    v13 = *(_DWORD *)(v5 + 84);
                    v12 = -1086231073;
                    if ( !v13 )
                      v12 = -167073740;
                    break;
                  case -1086231073:
                    if ( v13 > a3 || v13 > v6 )
                      v12 = -167073740;
                    else
                      v12 = -1826590854;
                    break;
                  default:
                    goto LABEL_29;
                }
              }
              if ( v12 != 705783012 )
                break;
              v12 = 64975193;
            }
LABEL_29:
            v4 = sub_140002F20((__int64)v8, (__int64)a2, (__int64)a2, a4, v5);
            v11 = -2085946315;
            break;
          default:
            v11 = -208548569;
            v5 = (__int64)a2 + a2[15];
            v6 = *(_DWORD *)(v5 + 80);
            break;
        }
      }
      if ( v11 != -208548569 )
        break;
      v8 = (void *)(*(__int64 (__fastcall **)(__int64, _QWORD, _QWORD, __int64, int))(*(_QWORD *)qword_140058D58 + 24i64))(
                     qword_140058D58,
                     0i64,
                     v6,
                     12288i64,
                     64);
      if ( v8 )
      {
        v11 = -1670234240;
      }
      else
      {
        v4 = 1;
        v11 = -1941455975;
      }
    }
    if ( v11 == -19119327 )
      return v4;
    if ( v11 == 488609850 )
    {
      v4 = sub_1400031A0((__int64)v8, (__int64)a2, v5);
      v11 = 2067042208;
    }
    else
    {
      v4 = sub_140003340((__int64)v8, (__int64)a2, v5);
      v11 = -19119327;
    }
  }
}


// --- Function: WinMain ---
int __stdcall WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd)
{
  int v4; // ebx
  void *v5; // rdi
  unsigned __int64 i; // rbx
  _QWORD *v7; // rax
  __int64 v8; // r9
  bool v9; // zf
  __int64 v10; // rax
  __int64 v11; // rax
  __int64 v13; // [rsp+20h] [rbp-E0h]
  __int64 v14; // [rsp+30h] [rbp-D0h]
  __int64 v15; // [rsp+40h] [rbp-C0h] BYREF
  int v16; // [rsp+48h] [rbp-B8h] BYREF
  char v17[256]; // [rsp+50h] [rbp-B0h] BYREF
  char v18[256]; // [rsp+150h] [rbp+50h] BYREF
  char v19[272]; // [rsp+250h] [rbp+150h] BYREF
  char v20[272]; // [rsp+360h] [rbp+260h] BYREF
  char v21[256]; // [rsp+470h] [rbp+370h] BYREF
  char v22[272]; // [rsp+570h] [rbp+470h] BYREF
  char v23[272]; // [rsp+680h] [rbp+580h] BYREF
  char v24[272]; // [rsp+790h] [rbp+690h] BYREF
  char v25[272]; // [rsp+8A0h] [rbp+7A0h] BYREF

  v15 = 0i64;
  v4 = 505614736;
  memset(v18, 0, sizeof(v18));
  memset(v21, 0, sizeof(v21));
  v16 = 260;
  while ( 1 )
  {
    while ( 1 )
    {
      while ( 1 )
      {
        while ( v4 > 3406574 )
        {
          switch ( v4 )
          {
            case 494115388:
              (*(void (__fastcall **)(__int64, _QWORD, char *, __int64))(*(_QWORD *)qword_140058D58 + 32i64))(
                qword_140058D58,
                0i64,
                v22,
                260i64);
              LODWORD(v13) = 0;
              if ( (*(unsigned int (__fastcall **)(__int64, _QWORD, __int64, _QWORD, __int64, char *))(*(_QWORD *)qword_140058D58 + 168i64))(
                     qword_140058D58,
                     0i64,
                     26i64,
                     0i64,
                     v13,
                     v23) )
              {
                v4 = 3406574;
              }
              else
              {
                sub_140003410(202, v18, 0x100ui64);
                (*(void (__fastcall **)(__int64, char *, __int64, char *, char *))(*(_QWORD *)qword_140058D58 + 184i64))(
                  qword_140058D58,
                  v20,
                  260i64,
                  v18,
                  v23);
                sub_140003410(244, v18, 0x100ui64);
                (*(void (__fastcall **)(__int64, char *, __int64, char *, char *))(*(_QWORD *)qword_140058D58 + 184i64))(
                  qword_140058D58,
                  v19,
                  260i64,
                  v18,
                  v20);
                sub_140003410(246, v18, 0x100ui64);
                (*(void (__fastcall **)(__int64, char *, __int64, char *, char *))(*(_QWORD *)qword_140058D58 + 184i64))(
                  qword_140058D58,
                  v25,
                  260i64,
                  v18,
                  v20);
                v4 = 2139468506;
              }
              break;
            case 505614736:
              sub_140003410(204, v18, 0x100ui64);
              (*(void (__fastcall **)(__int64, _QWORD, _QWORD, char *))(*(_QWORD *)qword_140058D58 + 64i64))(
                qword_140058D58,
                0i64,
                0i64,
                v18);
              (*(void (__fastcall **)(__int64))(*(_QWORD *)qword_140058D58 + 72i64))(qword_140058D58);
              v4 = -1577874389;
              break;
            case 967707925:
              sub_140003410(171, v18, 0x100ui64);
              sub_140003410(140, v21, 0x100ui64);
              LODWORD(v13) = 2;
              if ( !(*(unsigned int (__fastcall **)(__int64, __int64, char *, _QWORD, __int64, __int64 *))(*(_QWORD *)qword_140058D58 + 136i64))(
                      qword_140058D58,
                      -2147483647i64,
                      v18,
                      0i64,
                      v13,
                      &v15) )
              {
                v11 = -1i64;
                do
                  ++v11;
                while ( v19[v11] );
                LODWORD(v14) = v11 + 1;
                LODWORD(v13) = 1;
                (*(void (__fastcall **)(__int64, __int64, char *, _QWORD, __int64, char *, __int64))(*(_QWORD *)qword_140058D58 + 152i64))(
                  qword_140058D58,
                  v15,
                  v21,
                  0i64,
                  v13,
                  v19,
                  v14);
                (*(void (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 160i64))(qword_140058D58, v15);
              }
              v4 = -910691924;
              break;
            default:
              (*(void (__fastcall **)(__int64, char *, _QWORD))(*(_QWORD *)qword_140058D58 + 40i64))(
                qword_140058D58,
                v20,
                0i64);
              (*(void (__fastcall **)(__int64, char *, __int64))(*(_QWORD *)qword_140058D58 + 48i64))(
                qword_140058D58,
                v20,
                6i64);
              v4 = -727456055;
              break;
          }
        }
        if ( v4 != 3406574 )
          break;
        (*(void (__fastcall **)(__int64, _QWORD))(*(_QWORD *)qword_140058D58 + 112i64))(qword_140058D58, 0i64);
      }
      if ( v4 != -1577874389 )
        break;
      sub_140003410(171, v18, 0x100ui64);
      LODWORD(v13) = 1;
      if ( (*(unsigned int (__fastcall **)(__int64, __int64, char *, _QWORD, __int64, __int64 *))(*(_QWORD *)qword_140058D58
                                                                                                + 136i64))(
             qword_140058D58,
             -2147483647i64,
             v18,
             0i64,
             v13,
             &v15) )
      {
        v15 = 0i64;
LABEL_22:
        v4 = 494115388;
      }
      else
      {
        v4 = -1265492594;
      }
    }
    switch ( v4 )
    {
      case -1265492594:
        if ( !v15 )
          goto LABEL_22;
        sub_140003410(140, v18, 0x100ui64);
        v9 = (*(unsigned int (__fastcall **)(__int64, __int64, char *, _QWORD, _QWORD, char *, int *))(*(_QWORD *)qword_140058D58 + 144i64))(
               qword_140058D58,
               v15,
               v18,
               0i64,
               0i64,
               v24,
               &v16) == 0;
        v10 = *(_QWORD *)qword_140058D58;
        if ( v9 )
        {
          (*(void (__fastcall **)(__int64, __int64))(v10 + 160))(qword_140058D58, v15);
          v4 = -501572489;
        }
        else
        {
          (*(void (__fastcall **)(__int64, __int64))(v10 + 160))(qword_140058D58, v15);
          v4 = 494115388;
        }
        break;
      case -910691924:
        v5 = (void *)(*(__int64 (__fastcall **)(__int64, _QWORD, __int64, __int64, int))(*(_QWORD *)qword_140058D58
                                                                                       + 24i64))(
                       qword_140058D58,
                       0i64,
                       68608i64,
                       12288i64,
                       64);
        sub_1400011B0(v17, byte_140047A50);
        memcpy(v5, &unk_140047A70, 0x10C00ui64);
        for ( i = 0i64; i < 0x10C00; i += 16i64 )
          sub_1400018B0((_BYTE *)v5 + i, (__int64)v17);
        v7 = (_QWORD *)(*(__int64 (__fastcall **)(__int64, __int64))(*(_QWORD *)qword_140058D58 + 192i64))(
                         qword_140058D58,
                         16i64);
        *v7 = v5;
        v7[1] = 68608i64;
        sub_140003CE0((__int64)v7, (int *)v5, 0x10C00u, v8);
        v4 = 3406574;
        break;
      case -727456055:
        if ( (*(unsigned int (__fastcall **)(__int64, char *, char *, _QWORD))(*(_QWORD *)qword_140058D58 + 56i64))(
               qword_140058D58,
               v22,
               v19,
               0i64) )
        {
          (*(void (__fastcall **)(__int64, char *, __int64))(*(_QWORD *)qword_140058D58 + 48i64))(
            qword_140058D58,
            v19,
            6i64);
          v4 = 967707925;
        }
        else
        {
          v4 = 3406574;
        }
        break;
      default:
        v4 = -910691924;
        break;
    }
  }
}


// --- Function: sub_140004450 ---
__int64 __fastcall sub_140004450(__int64 a1)
{
  __int64 v1; // rcx
  __int64 result; // rax

  if ( a1 == _security_cookie )
  {
    v1 = __ROL8__(a1, 16);
    if ( !(_WORD)v1 )
      return result;
    a1 = __ROR8__(v1, 16);
  }
  return sub_140004588(a1);
}


// --- Function: sub_1400044DC ---
void __fastcall sub_1400044DC(_DWORD *a1)
{
  AcquireSRWLockExclusive(&SRWLock);
  while ( 1 )
  {
    if ( !*a1 )
    {
      *a1 = -1;
      goto LABEL_7;
    }
    if ( *a1 != -1 )
      break;
    SleepConditionVariableSRW(&ConditionVariable, &SRWLock, 0xFFFFFFFF, 0);
  }
  *(_DWORD *)(*((_QWORD *)NtCurrentTeb()->ThreadLocalStoragePointer + (unsigned int)TlsIndex) + 4i64) = dword_140008000;
LABEL_7:
  ReleaseSRWLockExclusive(&SRWLock);
}


// --- Function: sub_140004588 ---
__int64 __fastcall sub_140004588(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140058770 = retaddr;
  ContextRecord.Rcx = v3;
  dword_140058760 = -1073740791;
  dword_140058764 = 1;
  dword_140058778 = 1;
  unk_140058780 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000465C ---
__int64 sub_14000465C()
{
  return sub_140004670(8i64);
}


// --- Function: sub_140004670 ---
__int64 __fastcall sub_140004670(unsigned int a1)
{
  DWORD64 retaddr; // [rsp+28h] [rbp+0h]
  unsigned int v3; // [rsp+30h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(v3);
  capture_current_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_140058770 = retaddr;
  dword_140058760 = -1073740791;
  dword_140058764 = 1;
  dword_140058778 = 1;
  unk_140058780 = v3;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: j_j_free ---
// attributes: thunk
void __cdecl j_j_free(void *Block)
{
  j_free(Block);
}


// --- Function: sub_140004838 ---
_QWORD *__fastcall sub_140004838(_QWORD *a1, char a2)
{
  *a1 = &type_info::`vftable';
  if ( (a2 & 1) != 0 )
    j_j_free(a1);
  return a1;
}


// --- Function: sub_140004AD0 ---
__int64 __fastcall sub_140004AD0(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_alloc::`vftable';
  return a1;
}


// --- Function: sub_140004B0C ---
_QWORD *__fastcall sub_140004B0C(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad allocation";
  *a1 = &std::bad_alloc::`vftable';
  return a1;
}


// --- Function: sub_140004B2C ---
__int64 __fastcall sub_140004B2C(__int64 a1, __int64 a2)
{
  *(_QWORD *)a1 = &std::exception::`vftable';
  *(_OWORD *)(a1 + 8) = 0i64;
  _std_exception_copy(a2 + 8);
  *(_QWORD *)a1 = &std::bad_array_new_length::`vftable';
  return a1;
}


// --- Function: sub_140004B68 ---
_QWORD *__fastcall sub_140004B68(_QWORD *a1)
{
  a1[2] = 0i64;
  a1[1] = "bad array new length";
  *a1 = &std::bad_array_new_length::`vftable';
  return a1;
}


// --- Function: sub_140004C14 ---
void __noreturn sub_140004C14()
{
  _QWORD pExceptionObject[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_140004B0C(pExceptionObject);
  CxxThrowException(pExceptionObject, (_ThrowInfo *)&_TI2_AVbad_alloc_std__);
}


// --- Function: sub_140004C34 ---
void __noreturn sub_140004C34()
{
  _QWORD pExceptionObject[5]; // [rsp+20h] [rbp-28h] BYREF

  sub_140004B68(pExceptionObject);
  CxxThrowException(pExceptionObject, (_ThrowInfo *)&_TI3_AVbad_array_new_length_std__);
}


// --- Function: j_free ---
// attributes: thunk
void __cdecl j_free(void *Block)
{
  free(Block);
}


// --- Function: sub_140004CAC ---
char __fastcall sub_140004CAC(int a1)
{
  if ( !a1 )
    byte_140058CE8 = 1;
  sub_14000529C();
  if ( !(unsigned __int8)((__int64 (*)(void))sub_140004F80)() )
    return 0;
  if ( !(unsigned __int8)((__int64 (*)(void))sub_140004F80)() )
  {
    sub_140004F80(0i64);
    return 0;
  }
  return 1;
}


// --- Function: sub_140004EB0 ---
__int64 sub_140004EB0()
{
  uintptr_t v0; // rax
  __int64 result; // rax
  unsigned __int64 v2; // [rsp+20h] [rbp-10h] BYREF
  struct _FILETIME SystemTimeAsFileTime; // [rsp+40h] [rbp+10h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+48h] [rbp+18h] BYREF

  v0 = _security_cookie;
  if ( _security_cookie == 0x2B992DDFA232i64 )
  {
    SystemTimeAsFileTime = 0i64;
    GetSystemTimeAsFileTime(&SystemTimeAsFileTime);
    v2 = (unsigned __int64)SystemTimeAsFileTime;
    v2 ^= GetCurrentThreadId();
    v2 ^= GetCurrentProcessId();
    QueryPerformanceCounter(&PerformanceCount);
    v0 = ((unsigned __int64)&v2 ^ v2 ^ PerformanceCount.QuadPart ^ ((unsigned __int64)PerformanceCount.LowPart << 32)) & 0xFFFFFFFFFFFFi64;
    if ( v0 == 0x2B992DDFA232i64 )
      v0 = 0x2B992DDFA233i64;
    _security_cookie = v0;
  }
  result = ~v0;
  qword_140008080 = result;
  return result;
}


// --- Function: UserMathErrorFunction ---
__int64 __fastcall UserMathErrorFunction(struct _exception *a1)
{
  return 0i64;
}


// --- Function: sub_140004F70 ---
void sub_140004F70()
{
  InitializeSListHead(&stru_140058D20);
}


// --- Function: sub_140004F80 ---
char sub_140004F80()
{
  return 1;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_140004F88 ---
void *sub_140004F88()
{
  return &unk_140058D30;
}


// --- Function: sub_140004F90 ---
void *sub_140004F90()
{
  return &unk_140058D38;
}


// --- Function: sub_140004FC0 ---
void *sub_140004FC0()
{
  return &unk_140158EE0;
}


// --- Function: sub_140004FC8 ---
void *sub_140004FC8()
{
  return &unk_140158ED8;
}


// --- Function: sub_140004FD0 ---
void sub_140004FD0()
{
  dword_140058D40 = 0;
}


// --- Function: sub_140004FD8 ---
void __fastcall sub_140004FD8(unsigned int a1)
{
  DWORD64 Rip; // rbx
  struct _IMAGE_RUNTIME_FUNCTION_ENTRY *v3; // rax
  BOOL v4; // ebx
  struct _EXCEPTION_POINTERS ExceptionInfo; // [rsp+40h] [rbp-C0h] BYREF
  _QWORD v6[20]; // [rsp+50h] [rbp-B0h] BYREF
  struct _CONTEXT ContextRecord; // [rsp+F0h] [rbp-10h] BYREF
  DWORD64 retaddr; // [rsp+5C8h] [rbp+4C8h]
  __int64 v9; // [rsp+5D0h] [rbp+4D0h] BYREF
  unsigned __int64 ImageBase; // [rsp+5D8h] [rbp+4D8h] BYREF
  unsigned __int64 EstablisherFrame; // [rsp+5E0h] [rbp+4E0h] BYREF
  PVOID HandlerData; // [rsp+5E8h] [rbp+4E8h] BYREF

  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(a1);
  sub_140004FD0();
  memset(&ContextRecord, 0, sizeof(ContextRecord));
  RtlCaptureContext(&ContextRecord);
  Rip = ContextRecord.Rip;
  v3 = RtlLookupFunctionEntry(ContextRecord.Rip, &ImageBase, 0i64);
  if ( v3 )
    RtlVirtualUnwind(0, ImageBase, Rip, v3, &ContextRecord, &HandlerData, &EstablisherFrame, 0i64);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v9;
  memset(v6, 0, 0x98ui64);
  v6[2] = retaddr;
  v6[0] = 0x140000015i64;
  v4 = IsDebuggerPresent();
  ExceptionInfo.ExceptionRecord = (PEXCEPTION_RECORD)v6;
  ExceptionInfo.ContextRecord = &ContextRecord;
  SetUnhandledExceptionFilter(0i64);
  if ( !UnhandledExceptionFilter(&ExceptionInfo) && !v4 )
    sub_140004FD0();
}


// --- Function: j_UserMathErrorFunction ---
// attributes: thunk
__int64 __fastcall j_UserMathErrorFunction(struct _exception *a1)
{
  return UserMathErrorFunction(a1);
}


// --- Function: sub_140005164 ---
bool sub_140005164()
{
  HMODULE ModuleHandleW; // rax
  char *v1; // rcx
  bool result; // al

  ModuleHandleW = GetModuleHandleW(0i64);
  result = ModuleHandleW
        && *(_WORD *)ModuleHandleW == 23117
        && (v1 = (char *)ModuleHandleW + *((int *)ModuleHandleW + 15), *(_DWORD *)v1 == 17744)
        && *((_WORD *)v1 + 12) == 523
        && *((_DWORD *)v1 + 33) > 0xEu
        && *((_DWORD *)v1 + 62) != 0;
  return result;
}


// --- Function: sub_140005224 ---
void sub_140005224()
{
  void (**i)(void); // rbx

  for ( i = qword_140006FA8; i < qword_140006FA8; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_140005260 ---
void __fastcall sub_140005260()
{
  void (**i)(void); // rbx

  for ( i = &qword_140006FB8; i < &qword_140006FB8; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000529C ---
__int64 sub_14000529C()
{
  int v5; // er10
  int v6; // er8
  int v7; // er9
  int v8; // er14
  int v14; // edi
  int v15; // eax
  unsigned __int64 v16; // rax
  __int64 v17; // rcx
  int v18; // er8
  int v19; // er9
  int v20; // esi
  int v21; // er10
  unsigned int v22; // er11
  unsigned __int64 v38; // rax
  int v39; // eax
  unsigned __int64 v40; // rax
  __int64 v41; // rcx
  int v43; // [rsp+30h] [rbp+20h]

  _RAX = 0i64;
  __asm { cpuid }
  v5 = _RDX ^ 0x49656E69;
  v6 = _RCX ^ 0x6C65746E;
  v7 = _RBX;
  v8 = _RAX;
  _RAX = 1i64;
  __asm { cpuid }
  v14 = _RCX;
  if ( !(v7 ^ 0x756E6547 | v6 | v5)
    && ((qword_1400080A8 = -1i64, v15 = _RAX & 0xFFF3FF0, qword_1400080A0 = 0x8000i64, v15 == 67264)
     || v15 == 132704
     || v15 == 132720
     || (v16 = (unsigned int)(v15 - 198224), (unsigned int)v16 <= 0x20) && (v17 = 0x100010001i64, _bittest64(&v17, v16))) )
  {
    v18 = dword_140058D48 | 1;
    dword_140058D48 |= 1u;
  }
  else
  {
    v18 = dword_140058D48;
  }
  v19 = 0;
  v20 = 0;
  v21 = 0;
  v22 = 0;
  if ( v8 >= 7 )
  {
    _RAX = 7i64;
    __asm { cpuid }
    v20 = _RDX;
    v19 = _RBX;
    if ( (_RBX & 0x200) != 0 )
      dword_140058D48 = v18 | 2;
    if ( (int)_RAX >= 1 )
    {
      _RAX = 7i64;
      __asm { cpuid }
      v21 = _RDX;
    }
    _RAX = 36i64;
    if ( v8 >= 36 )
    {
      __asm { cpuid }
      v22 = _RBX;
    }
  }
  v38 = qword_140008090 & 0xFFFFFFFFFFFFFFFEui64;
  dword_140008098 = 1;
  dword_14000809C = 2;
  qword_140008090 &= ~1ui64;
  if ( (v14 & 0x100000) != 0 )
  {
    v38 &= ~0x10ui64;
    dword_140008098 = 2;
    qword_140008090 = v38;
    dword_14000809C = 6;
  }
  if ( (v14 & 0x8000000) != 0 )
  {
    __asm { xgetbv }
    v43 = v38;
    if ( (v14 & 0x10000000) == 0 || (v38 & 6) != 6 )
    {
LABEL_32:
      if ( (v21 & 0x200000) != 0 && (*(_QWORD *)&v43 & 0x80000i64) != 0 )
        qword_140008090 &= ~0x80ui64;
      return 0i64;
    }
    v39 = dword_14000809C | 8;
    dword_140008098 = 3;
    dword_14000809C |= 8u;
    if ( (v19 & 0x20) != 0 )
    {
      dword_140008098 = 5;
      dword_14000809C = v39 | 0x20;
      v40 = qword_140008090 & 0xFFFFFFFFFFFFFFFDui64;
      qword_140008090 &= ~2ui64;
      if ( (v19 & 0xD0030000) != -805109760 )
      {
LABEL_26:
        if ( (v20 & 0x800000) != 0 )
          qword_140008090 = v40 & 0xFFFFFFFFFEFFFFFFui64;
        if ( (v21 & 0x80000) != 0 && (v43 & 0xE0) == 0xE0 )
        {
          dword_140058D44 = v22 & 0x400FF;
          v41 = qword_140008090 & ~(HIWORD(v22) & 7 | 0x1000028i64);
          qword_140008090 = v41;
          if ( (v22 & 0x400FF) > 1 )
            qword_140008090 = v41 & 0xFFFFFFFFFFFFFFBFui64;
        }
        goto LABEL_32;
      }
      if ( (v43 & 0xE0) == 0xE0 )
      {
        dword_14000809C |= 0x40u;
        v40 = qword_140008090 & 0xFFFFFFFFFFFFFFDBui64;
        dword_140008098 = 6;
        qword_140008090 &= 0xFFFFFFFFFFFFFFDBui64;
        goto LABEL_26;
      }
    }
    v40 = qword_140008090;
    goto LABEL_26;
  }
  return 0i64;
}


// --- Function: __C_specific_handler ---
// attributes: thunk
EXCEPTION_DISPOSITION __cdecl _C_specific_handler(
        struct _EXCEPTION_RECORD *ExceptionRecord,
        void *EstablisherFrame,
        struct _CONTEXT *ContextRecord,
        struct _DISPATCHER_CONTEXT *DispatcherContext)
{
  return __C_specific_handler(ExceptionRecord, EstablisherFrame, ContextRecord, DispatcherContext);
}


// --- Function: __std_exception_copy ---
// attributes: thunk
__int64 __fastcall _std_exception_copy(__int64 a1)
{
  return __std_exception_copy(a1);
}


// --- Function: __std_exception_destroy ---
// attributes: thunk
__int64 _std_exception_destroy()
{
  return __std_exception_destroy();
}


// --- Function: _CxxThrowException ---
// attributes: thunk
void __stdcall __noreturn CxxThrowException(void *pExceptionObject, _ThrowInfo *pThrowInfo)
{
  _CxxThrowException(pExceptionObject, pThrowInfo);
}


// --- Function: __current_exception ---
// attributes: thunk
__int64 _current_exception()
{
  return __current_exception();
}


// --- Function: __current_exception_context ---
// attributes: thunk
__int64 _current_exception_context()
{
  return __current_exception_context();
}


// --- Function: memset ---
// attributes: thunk
void *__cdecl memset(void *a1, int Val, size_t Size)
{
  return __imp_memset(a1, Val, Size);
}


// --- Function: _callnewh ---
// attributes: thunk
int __cdecl callnewh(size_t Size)
{
  return _callnewh(Size);
}


// --- Function: malloc ---
// attributes: thunk
void *__cdecl malloc(size_t Size)
{
  return __imp_malloc(Size);
}


// --- Function: _seh_filter_exe ---
// attributes: thunk
int __cdecl seh_filter_exe(unsigned int ExceptionNum, struct _EXCEPTION_POINTERS *ExceptionPtr)
{
  return _seh_filter_exe(ExceptionNum, ExceptionPtr);
}


// --- Function: _set_app_type ---
// attributes: thunk
void __cdecl set_app_type(_crt_app_type Type)
{
  _set_app_type(Type);
}


// --- Function: __setusermatherr ---
// attributes: thunk
void __cdecl _setusermatherr(_UserMathErrorFunctionPointer UserMathErrorFunction)
{
  __setusermatherr(UserMathErrorFunction);
}


// --- Function: _configure_narrow_argv ---
// attributes: thunk
errno_t __cdecl configure_narrow_argv(_crt_argv_mode mode)
{
  return _configure_narrow_argv(mode);
}


// --- Function: _initialize_narrow_environment ---
// attributes: thunk
int __cdecl initialize_narrow_environment()
{
  return _initialize_narrow_environment();
}


// --- Function: _get_narrow_winmain_command_line ---
// attributes: thunk
char *__cdecl get_narrow_winmain_command_line()
{
  return _get_narrow_winmain_command_line();
}


// --- Function: _initterm ---
// attributes: thunk
void __cdecl initterm(_PVFV *First, _PVFV *Last)
{
  _initterm(First, Last);
}


// --- Function: _initterm_e ---
// attributes: thunk
int __cdecl initterm_e(_PIFV *First, _PIFV *Last)
{
  return _initterm_e(First, Last);
}


// --- Function: exit ---
// attributes: thunk
void __cdecl __noreturn exit(int Code)
{
  __imp_exit(Code);
}


// --- Function: _exit ---
// attributes: thunk
void __cdecl __noreturn exit(int Code)
{
  _exit(Code);
}


// --- Function: _set_fmode ---
// attributes: thunk
errno_t __cdecl set_fmode(int Mode)
{
  return _set_fmode(Mode);
}


// --- Function: _cexit ---
// attributes: thunk
void __cdecl cexit()
{
  _cexit();
}


// --- Function: _c_exit ---
// attributes: thunk
void __cdecl c_exit()
{
  _c_exit();
}


// --- Function: _register_thread_local_exe_atexit_callback ---
// attributes: thunk
void __cdecl register_thread_local_exe_atexit_callback(_tls_callback_type Callback)
{
  _register_thread_local_exe_atexit_callback(Callback);
}


// --- Function: _configthreadlocale ---
// attributes: thunk
int __cdecl configthreadlocale(int Flag)
{
  return _configthreadlocale(Flag);
}


// --- Function: _set_new_mode ---
// attributes: thunk
int __cdecl set_new_mode(int NewMode)
{
  return _set_new_mode(NewMode);
}


// --- Function: __p__commode ---
// attributes: thunk
int *__cdecl _p__commode()
{
  return __p__commode();
}


// --- Function: free ---
// attributes: thunk
void __cdecl free(void *Block)
{
  __imp_free(Block);
}


// --- Function: _initialize_onexit_table ---
// attributes: thunk
int __cdecl initialize_onexit_table(_onexit_table_t *Table)
{
  return _initialize_onexit_table(Table);
}


// --- Function: _register_onexit_function ---
// attributes: thunk
int __cdecl register_onexit_function(_onexit_table_t *Table, _onexit_t Function)
{
  return _register_onexit_function(Table, Function);
}


// --- Function: _crt_atexit ---
// attributes: thunk
int __cdecl crt_atexit(_PVFV Function)
{
  return _crt_atexit(Function);
}


// --- Function: terminate ---
// attributes: thunk
__int64 terminate()
{
  return __imp_terminate();
}


// --- Function: memcpy ---
// attributes: thunk
void *__cdecl memcpy(void *a1, const void *Src, size_t Size)
{
  return __imp_memcpy(a1, Src, Size);
}


// --- Function: _guard_dispatch_icall_nop ---
__int64 __fastcall guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


// --- Function: j__guard_dispatch_icall_nop ---
// attributes: thunk
__int64 __fastcall j__guard_dispatch_icall_nop()
{
  __int64 (*v0)(void); // rax

  return v0();
}


