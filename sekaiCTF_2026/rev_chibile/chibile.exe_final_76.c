// --- Function: sub_140001000 ---
void *sub_140001000()
{
  return &unk_140483690;
}


// --- Function: main ---
int __cdecl main(int argc, const char **argv, const char **envp)
{
  __int128 *v3; // rdi
  int v4; // ebx
  char *v5; // rsi
  __int64 v6; // rax
  __int128 v7; // xmm6
  __int64 v8; // xmm7_8
  HWND v9; // rcx
  char v11; // [rsp+28h] [rbp-E0h]
  __int128 v12; // [rsp+38h] [rbp-D0h] BYREF
  __int64 v13; // [rsp+48h] [rbp-C0h]
  __int128 v14; // [rsp+58h] [rbp-B0h] BYREF
  __int64 v15; // [rsp+68h] [rbp-A0h]
  _QWORD v16[3]; // [rsp+70h] [rbp-98h] BYREF
  int v17; // [rsp+88h] [rbp-80h]
  __int128 v18[3]; // [rsp+98h] [rbp-70h] BYREF
  char v19[1576]; // [rsp+C8h] [rbp-40h] BYREF
  __int128 v20; // [rsp+6F0h] [rbp+5E8h]
  int v21; // [rsp+700h] [rbp+5F8h]
  int v22; // [rsp+704h] [rbp+5FCh]
  char v23[328]; // [rsp+838h] [rbp+730h] BYREF
  __int128 v24; // [rsp+980h] [rbp+878h]
  int v25; // [rsp+990h] [rbp+888h]
  int v26; // [rsp+994h] [rbp+88Ch]
  __int128 v27; // [rsp+998h] [rbp+890h]
  int v28; // [rsp+9A8h] [rbp+8A0h]
  int v29; // [rsp+9ACh] [rbp+8A4h]
  __int128 v30; // [rsp+AB8h] [rbp+9B0h]
  __int128 v31; // [rsp+AC8h] [rbp+9C0h]
  __int128 v32; // [rsp+AD8h] [rbp+9D0h]
  int v33; // [rsp+AE8h] [rbp+9E0h]
  __int128 v34; // [rsp+AF0h] [rbp+9E8h]
  __int64 v35; // [rsp+B00h] [rbp+9F8h]
  __int128 v36; // [rsp+B18h] [rbp+A10h] BYREF
  __int64 v37; // [rsp+B28h] [rbp+A20h]

  if ( *__p___argc() > 1 && (*__p___argv())[1] )
  {
    v3 = &v36;
    v4 = 0;
    v5 = (*__p___argv())[1];
    while ( (unsigned int)sub_1400012E0(&v5[v4], "%2x") == 1 )
    {
      v4 += 2;
      *(_BYTE *)v3 = v11;
      v3 = (__int128 *)((char *)v3 + 1);
      if ( v4 >= 64 )
      {
        sub_14000B6D0(&v36);
        break;
      }
    }
  }
  SetConfigFlags(64i64);
  InitWindow(800i64, 700i64, "Chibile");
  SetTargetFPS(60i64);
  v6 = LoadImageFromMemory(&v36, ".png", &unk_14000D4B0, 13032i64);
  v7 = *(_OWORD *)v6;
  v8 = *(_QWORD *)(v6 + 16);
  if ( *(_QWORD *)v6 )
  {
    v14 = *(_OWORD *)v6;
    v15 = v8;
    SetWindowIcon(&v14);
    v12 = v7;
    v13 = v8;
    UnloadImage(&v12);
  }
  sub_140002A20(v19);
  while ( !(unsigned __int8)WindowShouldClose() )
  {
    fminf(0.050000001, GetFrameTime());
    sub_140002B20(v19);
    BeginDrawing();
    sub_140001CF0(v19);
    EndDrawing();
  }
  sub_14000B6F0(v23);
  if ( v26 )
  {
    v17 = v25;
    *(_OWORD *)&v16[1] = v24;
    UnloadTexture(&v16[1]);
  }
  if ( v29 )
  {
    v12 = v27;
    LODWORD(v13) = v28;
    UnloadTexture(&v12);
  }
  if ( v22 )
  {
    LODWORD(v15) = v21;
    v14 = v20;
    UnloadTexture(&v14);
  }
  if ( v33 )
  {
    v18[0] = v30;
    v18[2] = v32;
    v18[1] = v31;
    UnloadFont(v18);
  }
  if ( (_QWORD)v34 )
  {
    v36 = v34;
    v37 = v35;
    UnloadImage(&v36);
  }
  CloseWindow(v9);
  return 0;
}


// --- Function: sub_1400012E0 ---
int sub_1400012E0(char *Buffer, char *Format, ...)
{
  unsigned __int64 *v4; // rax
  va_list va; // [rsp+60h] [rbp+18h] BYREF

  va_start(va, Format);
  v4 = (unsigned __int64 *)sub_140001000();
  return _stdio_common_vsscanf(*v4, Buffer, 0xFFFFFFFFFFFFFFFFui64, Format, 0i64, va);
}


// --- Function: sub_140001340 ---
void *sub_140001340()
{
  return &unk_140483688;
}


// --- Function: sub_140001350 ---
__int64 __fastcall sub_140001350(__int64 a1, __int64 a2, int a3)
{
  __int64 result; // rax
  int v4; // er8
  __int64 v5; // rbx
  __int64 v6; // r9
  __int64 v7; // r11
  __int64 v8; // rdi
  int v9; // er8
  char v10; // cl

  result = *(unsigned int *)(a1 + 1504);
  v4 = a3 - 1;
  if ( (int)result <= v4 )
    v4 = *(_DWORD *)(a1 + 1504);
  v5 = v4;
  if ( v4 <= 0 )
  {
    *(_BYTE *)(v4 + a2) = 0;
  }
  else
  {
    v6 = a2;
    v7 = v4;
    v8 = a1 - a2 + 1376;
    do
    {
      v9 = *(unsigned __int8 *)(v8 + v6++);
      result = (unsigned int)(v9 - 32);
      v10 = v9 - 32;
      if ( (unsigned __int8)(v9 - 97) > 0x19u )
        v10 = v9;
      *(_BYTE *)(v6 - 1) = v10;
      --v7;
    }
    while ( v7 );
    *(_BYTE *)(v5 + a2) = 0;
  }
  return result;
}


// --- Function: sub_1400013D0 ---
void __fastcall sub_1400013D0(__int64 a1)
{
  int v2; // ebx
  _BYTE *v3; // rax
  _BYTE *v4; // rsi
  unsigned int v5; // er13
  __int64 v6; // rcx
  _BYTE *v7; // r14
  char v8; // dl
  unsigned int v9; // edi
  int v10; // edx
  unsigned int v11; // er15
  unsigned __int64 v12; // r15
  char *v13; // r8
  __int64 v14; // rax
  __int64 v15; // rdx
  char v16; // cl
  __int64 v17; // r14
  __int64 v18; // rax
  __int64 v19; // xmm0_8
  _BYTE *v20; // rax
  __int64 v21; // rax
  bool v22; // zf
  __int128 v24; // [rsp+30h] [rbp-D0h]
  __int128 v25; // [rsp+40h] [rbp-C0h] BYREF
  __int64 v26; // [rsp+50h] [rbp-B0h]
  __int64 v27; // [rsp+60h] [rbp-A0h]
  char v28[32]; // [rsp+70h] [rbp-90h] BYREF
  __int64 v29; // [rsp+90h] [rbp-70h]
  char v30[136]; // [rsp+98h] [rbp-68h] BYREF
  _BYTE Src[10]; // [rsp+120h] [rbp+20h] BYREF
  char v32; // [rsp+12Ah] [rbp+2Ah]
  char v33; // [rsp+12Bh] [rbp+2Bh]
  char v34; // [rsp+12Ch] [rbp+2Ch]
  char v35; // [rsp+12Dh] [rbp+2Dh]
  char v36; // [rsp+138h] [rbp+38h] BYREF
  char v37; // [rsp+139h] [rbp+39h] BYREF

  if ( !*(_DWORD *)(a1 + 2276) )
  {
    v2 = 318524;
    v3 = malloc(0x4DC3Cui64);
    v4 = v3;
    if ( v3 )
    {
      memcpy(v3, &unk_1404333A0, 0x4DC3Cui64);
      v5 = 0;
      v6 = a1 + 1777;
      v27 = a1 + 1777;
      qmemcpy(Src, "EASTER-EGG", sizeof(Src));
      while ( 1 )
      {
        v32 = v5 >> 5;
        v33 = v5 >> 13;
        v34 = v5 >> 21;
        v35 = v5 >> 29;
        sub_140004380(v28, v6, 32i64);
        v7 = Src;
        v8 = v29;
        v9 = 14;
        v29 += 14i64;
        v10 = v8 & 0x3F;
        if ( v10 )
        {
          v11 = 64 - v10;
          if ( (unsigned int)(64 - v10) > 0xE )
          {
            v30[v10] = 69;
            v30[v10 + 1] = 65;
            v30[v10 + 2] = 83;
            v30[v10 + 3] = 84;
            v30[v10 + 4] = 69;
            v30[v10 + 5] = 82;
            v30[v10 + 6] = 45;
            v30[v10 + 7] = 69;
            v30[v10 + 8] = 71;
            v30[v10 + 9] = 71;
            v30[v10 + 10] = v5 >> 5;
            v30[v10 + 11] = v5 >> 13;
            v30[v10 + 12] = v5 >> 21;
            v30[v10 + 13] = v5 >> 29;
            goto LABEL_14;
          }
          if ( v11 )
            memcpy(&v30[v10], Src, v11);
          sub_140005200(v28, v30);
          v7 = &Src[v11];
          v9 = 14 - v11;
          if ( 14 - v11 >= 0x40 )
          {
            v12 = (unsigned __int64)v9 >> 6;
            do
            {
              sub_140005200(v28, v7);
              v7 += 64;
              v9 -= 64;
              --v12;
            }
            while ( v12 );
          }
          if ( !v9 )
            goto LABEL_14;
        }
        memcpy(v30, v7, v9);
LABEL_14:
        sub_140003D20(v28, &v36);
        v13 = &v37;
        v14 = v5 + 2;
        do
        {
          if ( (unsigned int)(v14 - 2) >= 0x4DC3C )
            break;
          v4[(unsigned int)(v14 - 2)] ^= *(v13 - 1);
          if ( (unsigned int)(v14 - 1) >= 0x4DC3C )
            break;
          v4[(unsigned int)(v14 - 1)] ^= *v13;
          if ( (unsigned int)v14 >= 0x4DC3C )
            break;
          v4[v14] ^= v13[1];
          if ( (unsigned int)(v14 + 1) >= 0x4DC3C )
            break;
          v15 = (unsigned int)(v14 + 1);
          v14 = (unsigned int)(v14 + 4);
          v16 = v13[2];
          v13 += 4;
          v4[v15] ^= v16;
        }
        while ( -2 - v5 + (unsigned int)v14 < 0x20 );
        v6 = v27;
        v5 += 32;
        if ( v5 >= 0x4DC3C )
        {
          v17 = a1;
          v18 = LoadImageFromMemory(&v25, ".png", v4, 318524i64);
          v24 = *(_OWORD *)v18;
          v19 = *(_QWORD *)(v18 + 16);
          v20 = v4;
          do
          {
            *v20++ = 0;
            --v2;
          }
          while ( v2 );
          free(v4);
          if ( (_QWORD)v24 )
          {
            v26 = v19;
            v25 = v24;
            v21 = LoadTextureFromImage(Src, &v25);
            *(_OWORD *)(v17 + 2256) = *(_OWORD *)v21;
            *(_DWORD *)(v17 + 2272) = *(_DWORD *)(v21 + 16);
            v22 = *(_DWORD *)(v17 + 2256) == 0;
            v25 = v24;
            *(_DWORD *)(v17 + 2276) = !v22;
            v26 = v19;
            UnloadImage(&v25);
          }
          return;
        }
      }
    }
  }
}


// --- Function: sub_140001780 ---
__int64 __fastcall sub_140001780(__int64 a1, unsigned int a2, unsigned int a3, unsigned int a4, unsigned int a5)
{
  unsigned int v8; // edi
  int v10; // er12
  int v11; // edx
  int v12; // edi
  int v13; // er14
  int v14; // ebx
  int v15; // er13
  unsigned int v16; // er15
  unsigned int v17; // esi
  unsigned __int8 *v18; // r8
  int v19; // eax
  int v20; // eax
  bool v21; // zf
  __int128 v22; // xmm1
  __int128 v23; // xmm0
  int v24; // er12
  int v25; // ecx
  __int128 v26; // xmm1
  __int128 v27; // xmm0
  __int64 result; // rax
  int v29; // [rsp+30h] [rbp-B8h]
  __int64 v30; // [rsp+38h] [rbp-B0h]
  __int128 v31; // [rsp+50h] [rbp-98h] BYREF
  __int128 v32; // [rsp+60h] [rbp-88h]
  __int128 v33; // [rsp+70h] [rbp-78h]
  unsigned int v34; // [rsp+F0h] [rbp+8h]
  int v35; // [rsp+108h] [rbp+20h]

  v8 = a5;
  DrawRectangle(a2, a3, a4, a5, -1);
  a5 = -8224126;
  v34 = a2 + a4;
  DrawLine(a2, a3, a2 + a4, a3, -8224126);
  v10 = a3 + v8;
  a5 = -8224126;
  v35 = a3 + v8;
  DrawLine(a2, a3, a2, a3 + v8, -8224126);
  a5 = -11513776;
  DrawLine(a2 + 1, a3 + 1, a2 + a4 - 1, a3 + 1, -11513776);
  a5 = -11513776;
  DrawLine(a2 + 1, a3 + 1, a2 + 1, a3 + v8 - 1, -11513776);
  v11 = *(_DWORD *)(a1 + 1504);
  v12 = a2 + 6;
  v13 = a3 + 4;
  v29 = a2 + 6;
  v14 = 0;
  v15 = a2 + 6;
  v16 = a2 + 6;
  v17 = v13;
  if ( v11 >= 0 )
  {
    v18 = (unsigned __int8 *)(a1 + 1376);
    v30 = a1 + 1376;
    do
    {
      v19 = v13;
      if ( v14 != *(_DWORD *)(a1 + 1508) )
        v19 = v17;
      v17 = v19;
      v20 = v15;
      if ( v14 != *(_DWORD *)(a1 + 1508) )
        v20 = v16;
      v16 = v20;
      if ( v14 == v11 )
        break;
      v21 = *(_DWORD *)(a1 + 2592) == 0;
      LOWORD(a5) = *v18;
      if ( v21 )
      {
        v24 = MeasureText(&a5, 18i64);
      }
      else
      {
        v22 = *(_OWORD *)(a1 + 2560);
        v31 = *(_OWORD *)(a1 + 2544);
        v23 = *(_OWORD *)(a1 + 2576);
        v32 = v22;
        v33 = v23;
        v24 = (int)COERCE_FLOAT(MeasureTextEx(&v31, &a5));
      }
      v25 = v13 + 22;
      if ( v24 + v15 <= (int)(v34 - 10) )
        v25 = v13;
      if ( v24 + v15 <= (int)(v34 - 10) )
        v12 = v15;
      v13 = v25;
      if ( v25 + 22 <= v35 )
      {
        if ( *(_DWORD *)(a1 + 2592) )
        {
          v26 = *(_OWORD *)(a1 + 2560);
          v31 = *(_OWORD *)(a1 + 2544);
          v27 = *(_OWORD *)(a1 + 2576);
          v32 = v26;
          v33 = v27;
          DrawTextEx(
            &v31,
            &a5,
            _mm_unpacklo_ps((__m128)COERCE_UNSIGNED_INT((float)v12), (__m128)COERCE_UNSIGNED_INT((float)v25)).m128_u64[0]);
        }
        else
        {
          DrawText(&a5, (unsigned int)v12, (unsigned int)v25, 18i64, -16777216);
        }
      }
      v15 = v12 + v24;
      v11 = *(_DWORD *)(a1 + 1504);
      v18 = (unsigned __int8 *)(v30 + 1);
      v12 = v29;
      ++v14;
      ++v30;
    }
    while ( v14 <= v11 );
    v10 = v35;
  }
  result = (unsigned int)(int)(float)(*(float *)(a1 + 1512) * 3.0);
  if ( (result & 1) == 0 )
  {
    result = v17 + 22;
    if ( (int)result <= v10 )
    {
      a5 = -16777216;
      return DrawRectangle(v16, v17, 2i64, 20i64, -16777216);
    }
  }
  return result;
}


// --- Function: sub_140001B30 ---
__int64 __fastcall sub_140001B30(__int64 a1)
{
  __int64 result; // rax
  int v3; // ebp
  __int64 v4; // r14
  __int64 v5; // rbx

  result = sub_140009110();
  v3 = 0;
  v4 = 0i64;
  v5 = a1 + 20;
  do
  {
    if ( v3 >= *(_DWORD *)(a1 + 1900) )
      break;
    if ( *(_DWORD *)(v5 + 4) )
      DrawRectangle(
        (unsigned int)((int)*(float *)(v5 - 12) - 2),
        (unsigned int)((int)*(float *)(v5 - 8) - 2),
        (unsigned int)((int)*(float *)(v5 - 4) + 4),
        (unsigned int)((int)*(float *)v5 + 4),
        -2656256);
    result = sub_140008BB0(
               a1,
               *(unsigned __int8 *)(a1 + v4 + 1848),
               (int)*(float *)(v5 - 12),
               (int)*(float *)(v5 - 8),
               (int)*(float *)(v5 - 4),
               (int)*(float *)v5);
    ++v3;
    ++v4;
    v5 += 28i64;
  }
  while ( v4 < 49 );
  return result;
}


// --- Function: sub_140001C00 ---
unsigned __int64 __fastcall sub_140001C00(unsigned __int8 *a1, int a2)
{
  unsigned __int64 v4; // rax
  int v5; // er11
  unsigned __int64 v6; // rbx
  unsigned __int8 v7; // r9
  unsigned __int8 v8; // dl
  char v9; // cl
  unsigned __int64 v10; // r8
  unsigned __int64 v11; // rcx

  v4 = a2 ^ 0x84222325CBF29CE4ui64;
  v5 = 0;
  if ( a2 > 0 )
  {
    v6 = 0x9E3779B97F4A7C15ui64;
    do
    {
      v7 = *a1++;
      v8 = v7 - 32;
      v9 = v5;
      if ( (unsigned __int8)(v7 - 97) > 0x19u )
        v8 = v7;
      ++v5;
      v10 = v6 ^ ((unsigned __int64)v8 << (8 * (v9 & 7u)));
      v6 -= 0x2917014799A6026Di64;
      v11 = 0x94D049BB133111EBui64
          * ((0xBF58476D1CE4E5B9ui64 * (v4 ^ v10 ^ ((v4 ^ v10) >> 30))) ^ ((0xBF58476D1CE4E5B9ui64
                                                                          * (v4 ^ v10 ^ ((v4 ^ v10) >> 30))) >> 27));
      v4 = v11 ^ (v11 >> 31);
    }
    while ( v5 < a2 );
  }
  return v4 ^ 0xA7C5AC471B47852Dui64;
}


// --- Function: sub_140001CF0 ---
__int64 __fastcall sub_140001CF0(unsigned int *a1)
{
  __int64 result; // rax
  int v3; // eax
  float v4; // xmm6_4
  int v5; // ebx
  __m128i v6; // xmm4
  float v7; // xmm3_4
  float v8; // xmm2_4
  int v9; // eax
  char *v10; // rcx
  __int64 v11; // r9
  __int64 v12; // r8
  __int64 v13; // rdx
  int v14; // eax
  int v15; // eax
  int v16; // eax
  int v17; // eax
  int v18; // eax
  int v19; // eax
  int v20; // ecx
  float v21; // xmm4_4
  int v22; // eax
  float v23; // xmm5_4
  const char *v24; // rcx
  int v25; // ecx
  float v26; // xmm3_4
  int v27; // eax
  float v28; // xmm4_4
  int v29; // er8
  float v30; // xmm3_4
  __int64 v31; // [rsp+40h] [rbp-C0h] BYREF
  float v32; // [rsp+48h] [rbp-B8h]
  float v33; // [rsp+4Ch] [rbp-B4h]
  __int64 v34; // [rsp+50h] [rbp-B0h] BYREF
  float v35; // [rsp+58h] [rbp-A8h]
  float v36; // [rsp+5Ch] [rbp-A4h]
  __int128 v37; // [rsp+60h] [rbp-A0h] BYREF
  unsigned int v38; // [rsp+70h] [rbp-90h]
  char v39[64]; // [rsp+80h] [rbp-80h] BYREF
  char v40[16]; // [rsp+C0h] [rbp-40h] BYREF
  char Buffer[64]; // [rsp+D0h] [rbp-30h] BYREF

  if ( !a1[498] )
  {
    ClearBackground(4278190144i64);
    DrawRectangle(0i64, 0i64, 800i64, 32i64, -16777088);
    DrawText("Chibile - ERROR", 20i64, 6i64, 20i64, -1);
    DrawText("Anti-cheat initialization failed.", 40i64, 80i64, 20i64, -13162010);
    DrawText("Run Chibile_Launcher.exe as administrator.", 40i64, 120i64, 16i64, -8224126);
    return DrawText("Press ESC to exit.", 40i64, 150i64, 16i64, -6908266);
  }
  result = *a1;
  switch ( (_DWORD)result )
  {
    case 0:
      ClearBackground(4281474590i64);
      DrawRectangle(0i64, 0i64, 800i64, 30i64, -8388608);
      sub_140006410(Buffer, "Chibile - Level %d/%d");
      DrawText(Buffer, 15i64, 5i64, 20i64, -1);
      sub_140006410(v39, "Score: %d/%d");
      v3 = MeasureText(v39, 18i64);
      DrawText(v39, (unsigned int)(785 - v3), 6i64, 18i64, -14136);
      v4 = fminf(1.0, fmaxf(0.0, *((float *)a1 + 390) / *((float *)a1 + 391)));
      if ( v4 <= 0.5 )
      {
        v5 = -13162010;
        if ( v4 > 0.2 )
          v5 = -16713219;
      }
      else
      {
        v5 = -13573120;
      }
      DrawRectangle(20i64, 36i64, 760i64, 10i64, -12834776);
      DrawRectangle(20i64, 36i64, (unsigned int)(int)(float)(v4 * 760.0), 10i64, v5);
      sub_140006410(v40, "%.1fs");
      DrawText(v40, 740i64, 34i64, 14i64, -1);
      DrawRectangle(248i64, 53i64, 304i64, 224i64, -11518916);
      if ( a1[399] )
      {
        v6 = _mm_cvtsi32_si128(a1[396]);
        v7 = (float)(int)a1[395];
        v34 = 0i64;
        *(float *)v6.m128i_i32 = _mm_cvtepi32_ps(v6).m128_f32[0];
        v35 = v7;
        v8 = fminf(300.0 / v7, 220.0 / *(float *)v6.m128i_i32);
        v36 = *(float *)v6.m128i_i32;
        v32 = (float)(int)(float)(v7 * v8);
        *(float *)&v31 = (float)((300 - (int)(float)(v7 * v8)) / 2 + 250);
        v38 = a1[398];
        *((float *)&v31 + 1) = (float)((220 - (int)(float)(*(float *)v6.m128i_i32 * v8)) / 2 + 55);
        v33 = (float)(int)(float)(*(float *)v6.m128i_i32 * v8);
        v37 = *(_OWORD *)(a1 + 394);
        DrawTexturePro(&v37, &v34, &v31, _mm_unpacklo_ps((__m128)0i64, (__m128)0i64).m128_u64[0], 0, -1, -1);
      }
      else
      {
        DrawText("?", 380i64, 135i64, 60i64, -8887196);
      }
      DrawText("Type the character name", 20i64, 285i64, 18i64, -2307896);
      sub_140001780((__int64)a1, 0x14u, 0x131u, 0x2F8u, 0x23u);
      DrawText("[CLICK tiles]  [ENTER submit]  [BACKSPACE delete]  [ESC clear]", 20i64, 348i64, 12i64, -7571336);
      return sub_140001B30((__int64)a1);
    case 1:
      ClearBackground(4281474590i64);
      DrawRectangle(0i64, 0i64, 800i64, 30i64, -8388608);
      sub_140006410(Buffer, "Chibile - Level %d/%d");
      DrawText(Buffer, 15i64, 5i64, 20i64, -1);
      if ( a1[402] )
        DrawText("CORRECT!", 320i64, 200i64, 40i64, -13573120);
      else
        DrawText("WRONG!", 340i64, 200i64, 40i64, -13162010);
      sub_140006410(v39, "Score: %d/%d");
      v9 = MeasureText(v39, 20i64);
      v10 = v39;
      v11 = 20i64;
      v12 = 320i64;
      v13 = (unsigned int)((800 - v9) / 2);
      v14 = -3631466;
      return DrawText(v10, v13, v12, v11, v14);
    case 2:
      ClearBackground(4280816660i64);
      DrawRectangle(0i64, 0i64, 800i64, 30i64, -11534256);
      DrawText("Chibile - Game Over", 15i64, 5i64, 20i64, -1);
      sub_140006410(v39, "Final Score: %d / %d");
      v15 = MeasureText(v39, 30i64);
      DrawText(v39, (unsigned int)((800 - v15) / 2), 60i64, 30i64, -16721921);
      v16 = MeasureText("You completed all levels!", 20i64);
      DrawText("You completed all levels!", (unsigned int)((800 - v16) / 2), 110i64, 20i64, -1);
      v17 = MeasureText("But something feels off... like you missed a hidden path.", 16i64);
      DrawText(
        "But something feels off... like you missed a hidden path.",
        (unsigned int)((800 - v17) / 2),
        145i64,
        16i64,
        -3623756);
      v18 = MeasureText("There's a cheat code somewhere. Can you find it?", 16i64);
      DrawText(
        "There's a cheat code somewhere. Can you find it?",
        (unsigned int)((800 - v18) / 2),
        170i64,
        16i64,
        -4942186);
      v19 = MeasureText("Press ENTER to play again", 16i64);
      DrawText("Press ENTER to play again", (unsigned int)((800 - v19) / 2), 210i64, 16i64, -8231836);
      sub_140001780((__int64)a1, 0x14u, 0xFAu, 0x2F8u, 0x23u);
      DrawText("[CLICK tiles]  [ENTER submit]  [CTRL+V paste]", 20i64, 293i64, 12i64, -8887196);
      if ( a1[569] )
      {
        v20 = a1[565];
        v21 = 1.0;
        if ( v20 > 180 || (v22 = a1[566], v22 > 180) )
        {
          v22 = a1[566];
          v23 = (float)v20;
          v21 = fminf(180.0 / (float)v20, 180.0 / (float)v22);
        }
        else
        {
          v23 = (float)v20;
        }
        HIDWORD(v34) = 1108869120;
        v31 = 0i64;
        v32 = v23;
        v33 = (float)v22;
        *(float *)&v34 = (float)(780 - (int)(float)(v23 * v21));
        v35 = (float)(int)(float)(v23 * v21);
        v38 = a1[568];
        v36 = (float)(int)(float)((float)v22 * v21);
        v37 = *((_OWORD *)a1 + 141);
        DrawTexturePro(&v37, &v31, &v34, _mm_unpacklo_ps((__m128)0i64, (__m128)0i64).m128_u64[0], 0, -1, -1);
        return sub_140001B30((__int64)a1);
      }
      return sub_140001B30((__int64)a1);
    case 3:
      ClearBackground(4282384384i64);
      DrawRectangle(0i64, 0i64, 800i64, 30i64, -8388480);
      DrawText("??? SECRET ROOM ???", 300i64, 5i64, 20i64, -1);
      v24 = "Enter USER MODE variable value:";
LABEL_28:
      DrawText(v24, 20i64, 50i64, 16i64, -19276);
      sub_140001780((__int64)a1, 0x14u, 0x4Bu, 0x2F8u, 0x23u);
      if ( *((float *)a1 + 634) > 0.0 )
        DrawText(a1 + 570, 20i64, 120i64, 16i64, a1[635]);
      DrawText("[CLICK tiles]  [ENTER submit]  [ESC clear]", 20i64, 140i64, 12i64, -7576476);
      return sub_140001B30((__int64)a1);
    case 4:
      ClearBackground(4282384384i64);
      DrawRectangle(0i64, 0i64, 800i64, 30i64, -8388480);
      DrawText("??? KERNEL ACCESS ???", 290i64, 5i64, 20i64, -1);
      v24 = "Enter KERNEL MODE variable value:";
      goto LABEL_28;
    case 5:
      ClearBackground(4278195200i64);
      DrawRectangle(0i64, 0i64, 800i64, 30i64, -16744448);
      DrawText("!!! ACCESS GRANTED !!!", 280i64, 5i64, 20i64, -1);
      if ( a1[563] )
      {
        v25 = a1[559];
        v26 = 1.0;
        if ( v25 > 760 || (v27 = a1[560], v27 > 580) )
        {
          v27 = a1[560];
          v28 = (float)v25;
          v26 = fminf(760.0 / (float)v25, 580.0 / (float)v27);
        }
        else
        {
          v28 = (float)v25;
        }
        v31 = 0i64;
        v29 = (int)(float)(v28 * v26);
        v30 = v26 * (float)v27;
        v32 = v28;
        v33 = (float)v27;
        *(float *)&v34 = (float)((800 - v29) / 2);
        v38 = a1[562];
        v35 = (float)v29;
        *((float *)&v34 + 1) = (float)((580 - (int)v30) / 2 + 50);
        v36 = (float)(int)v30;
        v37 = *(_OWORD *)(a1 + 558);
        result = DrawTexturePro(&v37, &v31, &v34, _mm_unpacklo_ps((__m128)0i64, (__m128)0i64).m128_u64[0], 0, -1, -1);
      }
      else
      {
        result = DrawText(&unk_140010D80, 120i64, 200i64, 20i64, -13162010);
      }
      if ( *((float *)a1 + 634) > 0.0 )
      {
        v14 = a1[635];
        v10 = (char *)(a1 + 570);
        v13 = 20i64;
        v12 = 660i64;
        v11 = 16i64;
        return DrawText(v10, v13, v12, v11, v14);
      }
      break;
  }
  return result;
}


// --- Function: sub_140002A20 ---
__int64 __fastcall sub_140002A20(_DWORD *a1)
{
  __int64 result; // rax
  double Time; // xmm0_8

  memset(a1, 0, 0xA50ui64);
  a1[656] = 1;
  result = sub_14000B1C0(a1 + 476);
  a1[656] = result;
  a1[498] = result == 0;
  if ( !(_DWORD)result )
  {
    sub_140008F70(a1);
    sub_140008B20(a1);
    sub_1400090E0(a1);
    a1[648] = 0;
    sub_1400039D0((char *)a1 + 2157, 827441374);
    a1[556] = 1337;
    Time = GetTime();
    dword_140483080 = LODWORD(Time) ^ HIDWORD(Time);
    sub_140005F20(a1);
    sub_140006470(a1);
    sub_140005B80(a1, 0i64);
    result = sub_14000B6B0(a1 + 476, a1 + 500, 80i64);
    a1[520] = 1;
  }
  return result;
}


// --- Function: sub_140002B20 ---
unsigned __int64 __fastcall sub_140002B20(unsigned int *a1, float a2)
{
  unsigned __int64 result; // rax
  bool v3; // zf
  __int64 v5; // r15
  unsigned __int8 *v6; // rcx
  __int64 v7; // rdx
  unsigned __int8 *v8; // rcx
  __int64 v9; // rdx
  float v10; // xmm0_4
  float v11; // xmm0_4
  int v12; // eax
  __int128 v13; // xmm0
  _DWORD *v14; // rsi
  int v15; // edx
  int v16; // ecx
  int v17; // edx
  _BYTE *v18; // r8
  __int64 v19; // rdx
  int v20; // ecx
  _BYTE *v21; // r8
  int v22; // eax
  signed int v23; // eax
  char *ClipboardText; // rax
  char *v25; // r10
  char v26; // r9
  int v27; // ecx
  int v28; // edx
  _BYTE *v29; // rax
  __int64 v30; // rdx
  int v31; // eax
  _BYTE *v32; // r8
  __int64 v33; // rcx
  int v34; // eax
  __int64 v35; // rdx
  int v36; // er8
  __int64 v37; // rcx
  char *v38; // rax
  char v39; // r9
  __int64 v40; // rdx
  int v41; // eax
  _BYTE *v42; // r8
  int CharPressed; // eax
  __int64 v44; // rdx
  __int64 v45; // rcx
  _BYTE *v46; // r8
  __int64 v47; // r9
  signed int v48; // esi
  __int128 *v49; // r14
  __int64 v50; // rbp
  __int64 v51; // xmm6_8
  int v52; // eax
  signed int v53; // ebp
  _DWORD *v54; // rsi
  __int64 v55; // r14
  __int64 MousePosition; // xmm6_8
  double v57; // xmm6_8
  float v58; // xmm1_4
  int v59; // edx
  __int64 v60; // rcx
  __int64 v61; // r11
  char *v62; // r8
  char v63; // dl
  char v64; // r9
  char v65; // r10
  __int64 v66; // rdx
  __int64 v67; // rax
  const char *v68; // rdx
  unsigned __int8 *v69; // rcx
  __int64 v70; // rdx
  __int64 v71; // rax
  void *v72; // rsi
  __int64 v73; // rax
  __int128 v74; // xmm6
  __int64 v75; // xmm7_8
  __int64 v76; // rax
  __int128 v77; // [rsp+30h] [rbp-88h] BYREF
  unsigned int v78; // [rsp+40h] [rbp-78h]
  __int128 v79; // [rsp+50h] [rbp-68h] BYREF
  __int64 v80; // [rsp+60h] [rbp-58h]
  void *retaddr; // [rsp+B8h] [rbp+0h] BYREF
  unsigned int v82; // [rsp+C0h] [rbp+8h] BYREF
  unsigned int v83; // [rsp+C8h] [rbp+10h]

  result = (unsigned __int64)&retaddr;
  v3 = a1[498] == 0;
  *((float *)a1 + 378) = a2 + *((float *)a1 + 378);
  if ( v3 )
    return result;
  if ( a1[480] )
  {
    result = sub_14000B770(a1 + 476);
    if ( (_DWORD)result )
    {
      a1[656] = result;
      a1[498] = 0;
      return result;
    }
  }
  if ( !a1[498] )
    goto LABEL_183;
  if ( !a1[480] )
    goto LABEL_183;
  if ( !a1[490] )
    goto LABEL_183;
  if ( !a1[494] )
    goto LABEL_183;
  if ( !a1[520] )
    goto LABEL_183;
  if ( a1[500] != 1128418354 )
    goto LABEL_183;
  result = *a1;
  if ( a1[501] != (_DWORD)result )
    goto LABEL_183;
  result = a1[379];
  if ( a1[502] != (_DWORD)result )
    goto LABEL_183;
  result = a1[400];
  if ( a1[503] != (_DWORD)result )
    goto LABEL_183;
  result = a1[521];
  if ( a1[504] != (_DWORD)result )
    goto LABEL_183;
  result = a1[522];
  if ( a1[505] != (_DWORD)result )
    goto LABEL_183;
  result = a1[557];
  if ( a1[506] != (_DWORD)result )
    goto LABEL_183;
  result = a1[563];
  if ( a1[507] != (_DWORD)result )
    goto LABEL_183;
  v5 = -1i64;
  v6 = (unsigned __int8 *)(a1 + 523);
  v7 = -1i64;
  do
    ++v7;
  while ( v6[v7] );
  result = sub_140001C00(v6, v7);
  if ( *((_QWORD *)a1 + 254) != result )
    goto LABEL_183;
  v8 = (unsigned __int8 *)(a1 + 527);
  v9 = -1i64;
  do
    ++v9;
  while ( v8[v9] );
  result = sub_140001C00(v8, v9);
  if ( *((_QWORD *)a1 + 255) == result
    && (result = *((_QWORD *)a1 + 241), *((_QWORD *)a1 + 257) == result)
    && (result = *((_QWORD *)a1 + 244), *((_QWORD *)a1 + 258) == result)
    && (result = sub_140005CB0(a1 + 500), *((_QWORD *)a1 + 259) == result) )
  {
    v10 = *((float *)a1 + 634);
    if ( v10 > 0.0 )
      *((float *)a1 + 634) = v10 - a2;
    result = *a1;
    *((float *)a1 + 657) = *((float *)a1 + 657) - a2;
    if ( (_DWORD)result == 1 )
    {
      v11 = *((float *)a1 + 401) - a2;
      *((float *)a1 + 401) = v11;
      if ( v11 > 0.0 )
        return result;
      if ( a1[402] )
      {
        v12 = a1[379] + 1;
        a1[379] = v12;
        if ( v12 >= 10 )
        {
          if ( a1[399] )
          {
            v13 = *(_OWORD *)(a1 + 394);
            v78 = a1[398];
            v77 = v13;
            UnloadTexture(&v77);
            a1[399] = 0;
          }
          sub_1400013D0((__int64)a1);
          *((_BYTE *)a1 + 1376) = 0;
          *((_QWORD *)a1 + 188) = 0i64;
          *a1 = 2;
          return sub_140005B80(a1, 1i64);
        }
      }
      else
      {
        a1[379] = 0;
        a1[400] = 0;
        sub_140005F20(a1);
      }
      *a1 = 0;
      sub_140005B80(a1, 1i64);
      return sub_140006470(a1);
    }
    if ( (_DWORD)result == 5 )
      return result;
    v14 = a1 + 657;
    if ( (unsigned __int8)IsKeyDown(259i64) && *((float *)a1 + 657) <= 0.0 )
    {
      v15 = a1[377];
      if ( v15 > 0 )
      {
        v16 = a1[376];
        if ( v16 > 0 )
        {
          v17 = v15 - 1;
          if ( v17 < v16 - 1 )
          {
            v18 = (char *)a1 + v17 + 1376;
            do
            {
              ++v17;
              *v18 = v18[1];
              ++v18;
              v16 = a1[376];
            }
            while ( v17 < v16 - 1 );
          }
          --a1[377];
          a1[376] = v16 - 1;
          v14 = a1 + 657;
          *((_BYTE *)a1 + v16 + 1375) = 0;
        }
      }
      *v14 = 1036831949;
    }
    if ( (unsigned __int8)IsKeyReleased(259i64) )
      *v14 = 0;
    if ( (unsigned __int8)IsKeyPressed(261i64) )
    {
      v19 = (int)a1[377];
      v20 = a1[376];
      if ( (int)v19 < v20 )
      {
        if ( (int)v19 < v20 - 1 )
        {
          v21 = (char *)a1 + v19 + 1376;
          do
          {
            LODWORD(v19) = v19 + 1;
            *v21 = v21[1];
            ++v21;
            v20 = a1[376];
          }
          while ( (int)v19 < v20 - 1 );
        }
        a1[376] = v20 - 1;
        *((_BYTE *)a1 + v20 + 1375) = 0;
      }
    }
    if ( (unsigned __int8)IsKeyPressed(263i64) )
    {
      v22 = a1[377];
      if ( v22 > 0 )
        a1[377] = v22 - 1;
    }
    if ( (unsigned __int8)IsKeyPressed(262i64) )
    {
      v23 = a1[377];
      if ( v23 < (int)a1[376] )
        a1[377] = v23 + 1;
    }
    if ( (unsigned __int8)IsKeyPressed(268i64) )
      a1[377] = 0;
    if ( (unsigned __int8)IsKeyPressed(269i64) )
      a1[377] = a1[376];
    if ( (unsigned __int8)IsKeyDown(341i64) )
    {
      if ( (unsigned __int8)IsKeyPressed(86i64) )
      {
        ClipboardText = (char *)GetClipboardText();
        v25 = ClipboardText;
        if ( ClipboardText )
        {
          if ( *ClipboardText )
          {
            do
            {
              if ( (int)a1[376] >= 127 )
                break;
              v26 = *v25 - 32;
              v27 = 0;
              if ( (unsigned __int8)(*v25 - 97) > 0x19u )
                v26 = *v25;
              v28 = a1[475];
              if ( v28 > 0 )
              {
                v29 = a1 + 462;
                while ( *v29 != v26 )
                {
                  ++v27;
                  ++v29;
                  if ( v27 >= v28 )
                    goto LABEL_82;
                }
                v30 = (int)a1[376];
                v31 = a1[377];
                if ( (int)v30 > v31 )
                {
                  v32 = (char *)a1 + v30 + 1376;
                  do
                  {
                    LODWORD(v30) = v30 - 1;
                    *v32 = *(v32 - 1);
                    --v32;
                    v31 = a1[377];
                  }
                  while ( (int)v30 > v31 );
                }
                *((_BYTE *)a1 + v31 + 1376) = v26;
                v33 = (int)a1[376];
                ++a1[377];
                a1[376] = v33 + 1;
                *((_BYTE *)a1 + v33 + 1377) = 0;
              }
LABEL_82:
              ++v25;
            }
            while ( *v25 );
          }
        }
      }
    }
    v34 = ((__int64 (*)(void))GetCharPressed)();
    v35 = (unsigned int)v34;
    if ( v34 > 0 )
    {
      do
      {
        if ( (unsigned int)(v35 - 97) <= 0x19 )
          LOBYTE(v35) = v35 - 32;
        v36 = a1[475];
        v37 = 0i64;
        if ( v36 > 0 )
        {
          v38 = (char *)(a1 + 462);
          while ( 1 )
          {
            v39 = *v38;
            if ( *v38 == (_BYTE)v35 )
              break;
            v37 = (unsigned int)(v37 + 1);
            ++v38;
            if ( (int)v37 >= v36 )
              goto LABEL_96;
          }
          v40 = (int)a1[376];
          if ( (int)v40 < 127 )
          {
            v41 = a1[377];
            if ( (int)v40 > v41 )
            {
              v42 = (char *)a1 + v40 + 1376;
              do
              {
                LODWORD(v40) = v40 - 1;
                *v42 = *(v42 - 1);
                --v42;
                v41 = a1[377];
              }
              while ( (int)v40 > v41 );
            }
            *((_BYTE *)a1 + v41 + 1376) = v39;
            v37 = (int)a1[376];
            ++a1[377];
            a1[376] = v37 + 1;
            *((_BYTE *)a1 + v37 + 1377) = 0;
          }
        }
LABEL_96:
        CharPressed = GetCharPressed(v37);
        v35 = (unsigned int)CharPressed;
      }
      while ( CharPressed > 0 );
    }
    if ( (unsigned __int8)IsMouseButtonPressed(0i64, v35) )
    {
      v48 = 0;
      v49 = (__int128 *)(a1 + 2);
      v50 = 0i64;
      v51 = ((__int64 (*)(void))GetMousePosition)();
      while ( v48 < (int)a1[475] )
      {
        v77 = *v49;
        if ( (unsigned __int8)CheckCollisionPointRec(v51, &v77) )
        {
          v44 = (int)a1[376];
          v47 = *((unsigned __int8 *)a1 + v48 + 1848);
          if ( (int)v44 < 127 )
          {
            v52 = a1[377];
            if ( (int)v44 > v52 )
            {
              v46 = (char *)a1 + v44 + 1376;
              do
              {
                v44 = (unsigned int)(v44 - 1);
                *v46 = *(v46 - 1);
                --v46;
                v52 = a1[377];
              }
              while ( (int)v44 > v52 );
            }
            *((_BYTE *)a1 + v52 + 1376) = v47;
            v45 = (int)a1[376];
            ++a1[377];
            a1[376] = v45 + 1;
            *((_BYTE *)a1 + v45 + 1377) = 0;
          }
          break;
        }
        ++v48;
        ++v50;
        v49 = (__int128 *)((char *)v49 + 28);
        if ( v50 >= 49 )
          break;
      }
    }
    v53 = 0;
    v54 = a1 + 6;
    v55 = 0i64;
    MousePosition = GetMousePosition(v45, v44, v46, v47);
    do
    {
      if ( v53 >= (int)a1[475] )
        break;
      v77 = *((_OWORD *)v54 - 1);
      ++v53;
      *v54 = (unsigned __int8)CheckCollisionPointRec(MousePosition, &v77);
      ++v55;
      v54 += 7;
    }
    while ( v55 < 49 );
    if ( (unsigned __int8)IsKeyPressed(256i64) )
    {
      *((_QWORD *)a1 + 188) = 0i64;
      *((_BYTE *)a1 + 1376) = 0;
    }
    result = *a1;
    switch ( (_DWORD)result )
    {
      case 0:
        v57 = *((double *)a1 + 196);
        v58 = v57 - GetTime();
        *((float *)a1 + 390) = v58;
        if ( v58 <= 0.0 )
        {
          a1[402] = 0;
LABEL_130:
          v66 = 3i64 * (int)a1[a1[379] + 380];
LABEL_131:
          strncpy((char *)a1 + 1612, (const char *)*(&off_140011460 + v66 + 2), 0x1Fui64);
          a1[401] = 0x40000000;
          *a1 = 1;
          return sub_140005B80(a1, 1i64);
        }
        result = IsKeyPressed(257i64);
        if ( !(_BYTE)result )
          return result;
        v59 = a1[376];
        if ( v59 <= 0 )
          return result;
        v60 = (int)a1[a1[379] + 380];
        v61 = (__int64)*(&off_140011460 + 3 * v60 + 2);
        do
          ++v5;
        while ( *(_BYTE *)(v61 + v5) );
        if ( v59 == (_DWORD)v5 )
        {
          if ( (int)v5 <= 0 )
          {
LABEL_129:
            ++a1[400];
            a1[402] = 1;
            goto LABEL_130;
          }
          v62 = (char *)*(&off_140011460 + 3 * v60 + 2);
          while ( 1 )
          {
            v63 = *((_BYTE *)a1 + (_QWORD)v62 - v61 + 1376);
            v64 = *v62;
            v65 = v63 - 32;
            if ( (unsigned __int8)(v63 - 97) > 0x19u )
              v65 = *((_BYTE *)a1 + (_QWORD)v62 - v61 + 1376);
            if ( (unsigned __int8)(*v62 - 97) <= 0x19u )
              v64 -= 32;
            if ( v65 != v64 )
              break;
            if ( (__int64)&(++v62)[-v61] >= (int)v5 )
              goto LABEL_129;
          }
        }
        v67 = (int)a1[379];
        a1[402] = 0;
        v66 = 3i64 * (int)a1[v67 + 380];
        goto LABEL_131;
      case 2:
        result = IsKeyPressed(257i64);
        if ( (_BYTE)result )
        {
          if ( (int)a1[376] > 0 && (unsigned int)sub_140008960(a1) )
          {
            *((_BYTE *)a1 + 1376) = 0;
            *a1 = 3;
            *((_QWORD *)a1 + 188) = 0i64;
            sub_140005B80(a1, 1i64);
            *((_BYTE *)a1 + 2124) = 0;
            if ( a1[461]
              && (unsigned int)sub_140009930(
                                 (int)a1 + 2157,
                                 a1[556],
                                 (int)a1 + 1904,
                                 (int)a1 + 1809,
                                 (__int64)(a1 + 531)) )
            {
              v83 = -13573120;
              v68 = "SECRET ROOM UNLOCKED";
            }
            else
            {
              v83 = -13162010;
              v68 = "AC HANDSHAKE FAILED";
            }
            strncpy((char *)a1 + 2280, v68, 0xFFui64);
            result = v83;
            a1[635] = v83;
            a1[634] = 1077936128;
          }
          else
          {
            a1[379] = 0;
            a1[400] = 0;
            sub_140005F20(a1);
            *a1 = 0;
            sub_140005B80(a1, 1i64);
            return sub_140006470(a1);
          }
        }
        break;
      case 3:
        result = IsKeyPressed(257i64);
        if ( !(_BYTE)result || (int)a1[376] <= 0 )
          return result;
        sub_140001350((__int64)a1, (__int64)(a1 + 523), 16);
        a1[521] = 1;
        *((_QWORD *)a1 + 188) = 0i64;
        *((_BYTE *)a1 + 1376) = 0;
        v83 = -13573120;
        strncpy((char *)a1 + 2280, "USER VALUE SET", 0xFFui64);
        a1[635] = v83;
        a1[634] = 1077936128;
        *a1 = 4;
        return sub_140005B80(a1, 1i64);
      case 4:
        result = IsKeyPressed(257i64);
        if ( !(_BYTE)result || (int)a1[376] <= 0 )
          return result;
        sub_140001350((__int64)a1, (__int64)(a1 + 527), 16);
        *((_QWORD *)a1 + 188) = 0i64;
        *((_BYTE *)a1 + 1376) = 0;
        v83 = -16713219;
        strncpy((char *)a1 + 2280, "CONNECTING TO SERVER...", 0xFFui64);
        a1[635] = v83;
        a1[634] = 1077936128;
        result = sub_140005B80(a1, 1i64);
        if ( a1[498] )
        {
          if ( a1[480] )
          {
            if ( a1[490] )
            {
              if ( a1[494] )
              {
                if ( a1[520] )
                {
                  if ( a1[500] == 1128418354 )
                  {
                    result = *a1;
                    if ( a1[501] == (_DWORD)result )
                    {
                      result = a1[379];
                      if ( a1[502] == (_DWORD)result )
                      {
                        result = a1[400];
                        if ( a1[503] == (_DWORD)result )
                        {
                          result = a1[521];
                          if ( a1[504] == (_DWORD)result )
                          {
                            result = a1[522];
                            if ( a1[505] == (_DWORD)result )
                            {
                              result = a1[557];
                              if ( a1[506] == (_DWORD)result )
                              {
                                result = a1[563];
                                if ( a1[507] == (_DWORD)result )
                                {
                                  v69 = (unsigned __int8 *)(a1 + 523);
                                  v70 = -1i64;
                                  do
                                    ++v70;
                                  while ( v69[v70] );
                                  result = sub_140001C00(v69, v70);
                                  if ( *((_QWORD *)a1 + 254) == result )
                                  {
                                    do
                                      ++v5;
                                    while ( *((_BYTE *)a1 + v5 + 2108) );
                                    result = sub_140001C00((unsigned __int8 *)a1 + 2108, v5);
                                    if ( *((_QWORD *)a1 + 255) == result )
                                    {
                                      result = *((_QWORD *)a1 + 241);
                                      if ( *((_QWORD *)a1 + 257) == result )
                                      {
                                        result = *((_QWORD *)a1 + 244);
                                        if ( *((_QWORD *)a1 + 258) == result )
                                        {
                                          result = sub_140005CB0(a1 + 500);
                                          if ( *((_QWORD *)a1 + 259) == result )
                                          {
                                            v82 = 0;
                                            v71 = sub_14000A320(
                                                    (int)a1 + 2157,
                                                    a1[556],
                                                    (int)a1 + 2124,
                                                    (int)a1 + 2092,
                                                    (__int64)(a1 + 527),
                                                    (__int64)&v82);
                                            v72 = (void *)v71;
                                            if ( v71 && (int)v82 > 0 )
                                            {
                                              v73 = LoadImageFromMemory(&v77, ".png", v71, v82);
                                              v74 = *(_OWORD *)v73;
                                              v75 = *(_QWORD *)(v73 + 16);
                                              if ( *(_QWORD *)v73 )
                                              {
                                                v79 = *(_OWORD *)v73;
                                                v80 = v75;
                                                v76 = LoadTextureFromImage(&v77, &v79);
                                                v79 = v74;
                                                v80 = v75;
                                                *(_OWORD *)(a1 + 558) = *(_OWORD *)v76;
                                                a1[562] = *(_DWORD *)(v76 + 16);
                                                a1[563] = a1[558] != 0;
                                                UnloadImage(&v79);
                                              }
                                              free(v72);
                                            }
                                            if ( !a1[563] )
                                            {
                                              a1[557] = 0;
                                              sub_140005B80(a1, 1i64);
                                              v83 = -13162010;
                                              strncpy((char *)a1 + 2280, "ACCESS DENIED", 0xFFui64);
                                              result = v83;
                                              a1[635] = v83;
                                              a1[634] = 1077936128;
                                              return result;
                                            }
                                            a1[522] = 1;
                                            a1[557] = 1;
                                            v83 = -13573120;
                                            strncpy((char *)a1 + 2280, "ACCESS GRANTED", 0xFFui64);
                                            a1[635] = v83;
                                            a1[634] = 1077936128;
                                            *a1 = 5;
                                            return sub_140005B80(a1, 1i64);
                                          }
                                        }
                                      }
                                    }
                                  }
                                }
                              }
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
        a1[498] = 0;
        a1[656] = 6;
        if ( a1[480] )
          a1[496] = 6;
        break;
      default:
        return result;
    }
  }
  else
  {
LABEL_183:
    a1[656] = 6;
    a1[498] = 0;
    if ( a1[480] )
      a1[496] = 6;
  }
  return result;
}


// --- Function: sub_1400039D0 ---
char __fastcall sub_1400039D0(void *a1, int a2, __int64 a3, int a4, int a5)
{
  int v5; // ebp
  size_t v10; // r8
  int v15; // er14
  unsigned int v16; // ebp
  int v17; // esi
  unsigned int v18; // eax
  int v19; // ebx
  char v20; // al
  char v21; // dl
  int v22; // esi
  int v23; // edi
  unsigned int v24; // er10
  int v25; // ebx
  char v26; // cl
  char v27; // dl
  int v28; // esi
  unsigned __int8 v29; // cl
  int v30; // edi
  unsigned int v31; // er8
  int v32; // ebx
  char v33; // cl
  char v34; // dl
  unsigned __int8 v35; // cl
  int v36; // er11
  unsigned int v37; // er9
  int v38; // ebx
  char v39; // cl
  char v40; // dl
  unsigned __int8 v41; // cl
  int v42; // er10
  unsigned int v43; // er8
  char v44; // cl
  char v45; // dl
  unsigned __int8 v46; // cl
  unsigned int v47; // ecx
  int v48; // er8
  char v49; // r11
  char v50; // cl
  int v51; // esi
  unsigned __int8 v52; // r11
  unsigned int v53; // ebx
  char v54; // dl
  char v55; // cl
  unsigned __int8 v56; // dl
  unsigned int v59; // [rsp+80h] [rbp+28h]

  v5 = a5;
  _RAX = 0i64;
  v10 = a2;
  __asm { cpuid }
  if ( !(_DWORD)_RBX )
    v5 = a5 ^ 0xDEAD;
  if ( !NtCurrentTeb() )
    v5 ^= 0xBEEFu;
  v59 = -2048144789;
  v15 = v5 ^ 0x7F4A7C15;
  v16 = v5 - 1640531527;
  v17 = 0;
  LOBYTE(v18) = (unsigned __int8)memset(a1, 0, v10);
  while ( v17 < a4 )
  {
    v19 = (v16 ^ HIWORD(v16)) + 12345 + 1103515245 * v15;
    v20 = BYTE1(v16) ^ *(_BYTE *)(v17 + a3) ^ HIBYTE(v19);
    v21 = 61 * v17;
    v22 = v17 + 1;
    v23 = v22;
    LOBYTE(v18) = v21 ^ v20;
    v24 = __ROL4__(v19 + v16 + (unsigned __int8)v18, (v18 & 7) + 1);
    if ( (_BYTE)v18 == 127 )
      break;
    if ( (_BYTE)v18 == 49 )
    {
      v25 = (v24 ^ HIWORD(v24)) + 12345 + 1103515245 * v19;
      v26 = BYTE1(v24) ^ *(_BYTE *)(v22 + a3) ^ HIBYTE(v25);
      v27 = 61 * v22;
      v28 = v22 + 1;
      v29 = v27 ^ v26;
      v30 = v29;
      v31 = __ROL4__(v25 + v29 + v24, (v29 & 7) + 1);
      v32 = (v31 ^ HIWORD(v31)) + 12345 + 1103515245 * v25;
      v33 = BYTE1(v31) ^ *(_BYTE *)(v28 + a3) ^ HIBYTE(v32);
      v34 = 61 * v28++;
      v35 = v34 ^ v33;
      v36 = v35;
      v37 = __ROL4__(v32 + v35 + v31, (v35 & 7) + 1);
      v38 = (v37 ^ HIWORD(v37)) + 12345 + 1103515245 * v32;
      v39 = BYTE1(v37) ^ *(_BYTE *)(v28 + a3) ^ HIBYTE(v38);
      v40 = 61 * v28++;
      v41 = v40 ^ v39;
      v42 = v41;
      v43 = __ROL4__(v38 + v41 + v37, (v41 & 7) + 1);
      v15 = (v43 ^ HIWORD(v43)) + 12345 + 1103515245 * v38;
      v44 = BYTE1(v43) ^ *(_BYTE *)(v28 + a3) ^ HIBYTE(v15);
      v45 = 61 * v28;
      v17 = v28 + 1;
      v46 = v45 ^ v44;
      v16 = __ROL4__(v15 + v46 + v43, (v46 & 7) + 1);
      v47 = v30 | ((v36 | ((v42 | (v46 << 8)) << 8)) << 8);
      v18 = __ROL4__((v59 ^ v47) + 73244475, ((v47 >> 27) & 7) + 3);
      v59 = v18;
    }
    else
    {
      if ( (_BYTE)v18 != 82 )
        return v18;
      v48 = 1103515245 * v19 + (v24 ^ HIWORD(v24));
      v49 = BYTE1(v24) ^ *(_BYTE *)(v22 + a3) ^ ((unsigned int)(v48 + 12345) >> 24);
      v50 = 61 * v22;
      v51 = v22 + 1;
      v52 = v50 ^ v49;
      v53 = __ROL4__(v24 + 12345 + v52 + v48, (v52 & 7) + 1);
      v15 = (v53 ^ HIWORD(v53)) - 740551042 + 1103515245 * v48;
      v54 = BYTE1(v53) ^ *(_BYTE *)(v51 + a3) ^ HIBYTE(v15);
      LOBYTE(v18) = v51;
      v55 = 61 * v51;
      v17 = v23 + 2;
      v56 = v55 ^ v54;
      v16 = __ROL4__(v15 + v53 + v56, (v56 & 7) + 1);
      if ( v52 < a2 )
      {
        LOBYTE(v18) = v52;
        *((_BYTE *)a1 + v52) = (17 * v52) ^ ((unsigned int)(v48 + 12345) >> 16) ^ (v59 >> (8 * (v52 & 3))) ^ v56;
      }
    }
  }
  return v18;
}


// --- Function: sub_140003D20 ---
__int64 __fastcall sub_140003D20(_BYTE *a1, __int64 a2)
{
  _BYTE *v3; // r15
  unsigned int v4; // edi
  char *v5; // rcx
  int v6; // eax
  char *v7; // rbx
  __int64 v8; // rdx
  unsigned int v9; // esi
  unsigned int v10; // er14
  unsigned int v11; // eax
  __int64 v12; // rsi
  unsigned __int64 v13; // r14
  char v14; // al
  char *v15; // r14
  int v16; // esi
  unsigned int v17; // ebx
  int v18; // eax
  unsigned int v19; // er12
  char *v20; // r8
  __int64 v21; // rdx
  unsigned __int64 v22; // rdi
  char *v23; // rax
  int v24; // eax
  int *v25; // rcx
  __int64 result; // rax
  bool v27; // zf
  int v28[8]; // [rsp+20h] [rbp-79h] BYREF
  __int64 v29; // [rsp+40h] [rbp-59h]
  char v30[72]; // [rsp+48h] [rbp-51h] BYREF
  char Src[32]; // [rsp+90h] [rbp-9h] BYREF

  v3 = a1;
  sub_140005890(a1, Src);
  v4 = 0;
  v28[0] = 1779033703;
  v29 = 0i64;
  v28[1] = -1150833019;
  v5 = v30;
  v28[2] = 1013904242;
  v6 = 64;
  v28[3] = -1521486534;
  v28[4] = 1359893119;
  v28[5] = -1694144372;
  v28[6] = 528734635;
  v28[7] = 1541459225;
  do
  {
    *v5++ = 0;
    --v6;
  }
  while ( v6 );
  v7 = v3 + 104;
  v8 = v29 & 0x3F;
  v9 = 64;
  v29 += 64i64;
  v10 = v8;
  if ( !(_DWORD)v8 )
  {
LABEL_9:
    v13 = (unsigned __int64)v9 >> 6;
    do
    {
      sub_140005200(v28, v7);
      v7 += 64;
      v9 -= 64;
      --v13;
    }
    while ( v13 );
LABEL_11:
    if ( v9 )
      memcpy(v30, v7, v9);
    goto LABEL_13;
  }
  v11 = 64 - v8;
  if ( (unsigned int)(64 - v8) <= 0x40 )
  {
    v12 = v11;
    if ( v11 )
      memcpy(&v30[(unsigned int)v8], v3 + 104, v11);
    sub_140005200(v28, v30);
    v7 += v12;
    v9 = v10;
    if ( v10 < 0x40 )
      goto LABEL_11;
    goto LABEL_9;
  }
  v30[v8] = *v7;
  v30[(unsigned int)(v8 + 1)] = v3[105];
  v30[(unsigned int)(v8 + 2)] = v3[106];
  v30[(unsigned int)(v8 + 3)] = v3[107];
  v30[(unsigned int)(v8 + 4)] = v3[108];
  v30[(unsigned int)(v8 + 5)] = v3[109];
  v30[(unsigned int)(v8 + 6)] = v3[110];
  v30[(unsigned int)(v8 + 7)] = v3[111];
  v30[(unsigned int)(v8 + 8)] = v3[112];
  v30[(unsigned int)(v8 + 9)] = v3[113];
  v30[(unsigned int)(v8 + 10)] = v3[114];
  v30[(unsigned int)(v8 + 11)] = v3[115];
  v30[(unsigned int)(v8 + 12)] = v3[116];
  v30[(unsigned int)(v8 + 13)] = v3[117];
  v30[(unsigned int)(v8 + 14)] = v3[118];
  v30[(unsigned int)(v8 + 15)] = v3[119];
  v30[(unsigned int)(v8 + 16)] = v3[120];
  v30[(unsigned int)(v8 + 17)] = v3[121];
  v30[(unsigned int)(v8 + 18)] = v3[122];
  v30[(unsigned int)(v8 + 19)] = v3[123];
  v30[(unsigned int)(v8 + 20)] = v3[124];
  v30[(unsigned int)(v8 + 21)] = v3[125];
  v30[(unsigned int)(v8 + 22)] = v3[126];
  v30[(unsigned int)(v8 + 23)] = v3[127];
  v30[(unsigned int)(v8 + 24)] = v3[128];
  v30[(unsigned int)(v8 + 25)] = v3[129];
  v30[(unsigned int)(v8 + 26)] = v3[130];
  v30[(unsigned int)(v8 + 27)] = v3[131];
  v30[(unsigned int)(v8 + 28)] = v3[132];
  v30[(unsigned int)(v8 + 29)] = v3[133];
  v30[(unsigned int)(v8 + 30)] = v3[134];
  v30[(unsigned int)(v8 + 31)] = v3[135];
  v30[(unsigned int)(v8 + 32)] = v3[136];
  v30[(unsigned int)(v8 + 33)] = v3[137];
  v30[(unsigned int)(v8 + 34)] = v3[138];
  v30[(unsigned int)(v8 + 35)] = v3[139];
  v30[(unsigned int)(v8 + 36)] = v3[140];
  v30[(unsigned int)(v8 + 37)] = v3[141];
  v30[(unsigned int)(v8 + 38)] = v3[142];
  v30[(unsigned int)(v8 + 39)] = v3[143];
  v30[(unsigned int)(v8 + 40)] = v3[144];
  v30[(unsigned int)(v8 + 41)] = v3[145];
  v30[(unsigned int)(v8 + 42)] = v3[146];
  v30[(unsigned int)(v8 + 43)] = v3[147];
  v30[(unsigned int)(v8 + 44)] = v3[148];
  v30[(unsigned int)(v8 + 45)] = v3[149];
  v30[(unsigned int)(v8 + 46)] = v3[150];
  v30[(unsigned int)(v8 + 47)] = v3[151];
  v30[(unsigned int)(v8 + 48)] = v3[152];
  v30[(unsigned int)(v8 + 49)] = v3[153];
  v30[(unsigned int)(v8 + 50)] = v3[154];
  v30[(unsigned int)(v8 + 51)] = v3[155];
  v30[(unsigned int)(v8 + 52)] = v3[156];
  v30[(unsigned int)(v8 + 53)] = v3[157];
  v30[(unsigned int)(v8 + 54)] = v3[158];
  v30[(unsigned int)(v8 + 55)] = v3[159];
  v30[(unsigned int)(v8 + 56)] = v3[160];
  v30[(unsigned int)(v8 + 57)] = v3[161];
  v30[(unsigned int)(v8 + 58)] = v3[162];
  v30[(unsigned int)(v8 + 59)] = v3[163];
  v30[(unsigned int)(v8 + 60)] = v3[164];
  v30[(unsigned int)(v8 + 61)] = v3[165];
  v30[(unsigned int)(v8 + 62)] = v3[166];
  v30[(unsigned int)(v8 + 63)] = v3[167];
LABEL_13:
  v14 = v29;
  v15 = Src;
  v16 = 32;
  v17 = 32;
  v29 += 32i64;
  v18 = v14 & 0x3F;
  if ( !v18 )
    goto LABEL_23;
  v19 = 64 - v18;
  if ( (unsigned int)(64 - v18) > 0x20 )
  {
    v30[v18] = Src[0];
    v30[v18 + 1] = Src[1];
    v30[v18 + 2] = Src[2];
    v30[v18 + 3] = Src[3];
    v30[v18 + 4] = Src[4];
    v30[v18 + 5] = Src[5];
    v30[v18 + 6] = Src[6];
    v30[v18 + 7] = Src[7];
    v30[v18 + 8] = Src[8];
    v30[v18 + 9] = Src[9];
    v30[v18 + 10] = Src[10];
    v30[v18 + 11] = Src[11];
    v30[v18 + 12] = Src[12];
    v30[v18 + 13] = Src[13];
    v30[v18 + 14] = Src[14];
    v30[v18 + 15] = Src[15];
    v30[v18 + 16] = Src[16];
    v30[v18 + 17] = Src[17];
    v30[v18 + 18] = Src[18];
    v30[v18 + 19] = Src[19];
    v30[v18 + 20] = Src[20];
    v30[v18 + 21] = Src[21];
    v30[v18 + 22] = Src[22];
    v30[v18 + 23] = Src[23];
    v30[v18 + 24] = Src[24];
    v30[v18 + 25] = Src[25];
    v30[v18 + 26] = Src[26];
    v30[v18 + 27] = Src[27];
    v30[v18 + 28] = Src[28];
    v30[v18 + 29] = Src[29];
    v30[v18 + 30] = Src[30];
    v30[v18 + 31] = Src[31];
    goto LABEL_24;
  }
  if ( v19 )
  {
    v20 = Src;
    do
    {
      v21 = v4 + v18;
      ++v4;
      v30[v21] = *v20++;
    }
    while ( v4 < v19 );
  }
  sub_140005200(v28, v30);
  v15 = &Src[v19];
  v17 = 32 - v19;
  if ( 32 - v19 >= 0x40 )
  {
    v22 = (unsigned __int64)v17 >> 6;
    do
    {
      sub_140005200(v28, v15);
      v15 += 64;
      v17 -= 64;
      --v22;
    }
    while ( v22 );
  }
  if ( v17 )
LABEL_23:
    memcpy(v30, v15, v17);
LABEL_24:
  sub_140005890(v28, a2);
  v23 = Src;
  do
  {
    *v23++ = 0;
    --v16;
  }
  while ( v16 );
  v24 = 104;
  v25 = v28;
  do
  {
    *(_BYTE *)v25 = 0;
    v25 = (int *)((char *)v25 + 1);
    --v24;
  }
  while ( v24 );
  LODWORD(result) = 168;
  do
  {
    *v3++ = 0;
    v27 = (_DWORD)result == 1;
    result = (unsigned int)(result - 1);
  }
  while ( !v27 );
  return result;
}


// --- Function: sub_140004380 ---
char *__fastcall sub_140004380(int *a1, const void *a2, int a3)
{
  __int64 v3; // rdi
  char *v4; // rbx
  char *v5; // rcx
  int v6; // eax
  int v7; // eax
  __int64 v8; // rax
  bool v9; // cf
  char *v10; // r9
  char *v11; // r10
  _BYTE *v12; // rax
  char *v13; // r11
  char *v14; // rdi
  char *v15; // r14
  char *v16; // r15
  char *v17; // r12
  char *v18; // r13
  _BYTE *v19; // rsi
  char *v20; // rcx
  char *v21; // rbx
  __int64 v22; // r8
  char v23; // cl
  char v24; // dl
  char v25; // cl
  char v26; // dl
  char v27; // cl
  char v28; // dl
  char v29; // cl
  char v30; // dl
  char v31; // cl
  char v32; // cl
  char v33; // cl
  char v34; // cl
  char v35; // cl
  char v36; // dl
  char v37; // dl
  char v38; // cl
  char v39; // cl
  char v40; // cl
  char v41; // cl
  char v42; // cl
  char v43; // cl
  char v44; // cl
  char v45; // cl
  char v46; // cl
  char v47; // cl
  char v48; // cl
  char v49; // cl
  char v50; // cl
  char v51; // cl
  char v52; // cl
  char v53; // cl
  char v54; // cl
  char v55; // cl
  char v56; // cl
  char v57; // dl
  int v58; // esi
  int v59; // eax
  _BYTE *v60; // rcx
  int v61; // edx
  char *p_Src; // rdi
  __int64 v63; // rdx
  unsigned int v64; // er14
  unsigned int v65; // er12
  unsigned int v66; // eax
  __int64 v67; // rax
  bool v68; // cf
  __int64 v69; // rdi
  unsigned __int64 v70; // r15
  signed __int64 v71; // rbx
  __int64 v72; // rcx
  char *v73; // rcx
  int v74; // eax
  char *result; // rax
  _BYTE *v76; // [rsp+20h] [rbp-E0h]
  char *v77; // [rsp+30h] [rbp-D0h]
  char *v78; // [rsp+38h] [rbp-C8h]
  char *v79; // [rsp+40h] [rbp-C0h]
  char *v80; // [rsp+48h] [rbp-B8h]
  char *v81; // [rsp+50h] [rbp-B0h]
  char *v82; // [rsp+58h] [rbp-A8h]
  char *v83; // [rsp+60h] [rbp-A0h]
  char *v84; // [rsp+68h] [rbp-98h]
  char *v85; // [rsp+70h] [rbp-90h]
  char *v86; // [rsp+78h] [rbp-88h]
  char *v87; // [rsp+80h] [rbp-80h]
  char *v88; // [rsp+88h] [rbp-78h]
  char *v89; // [rsp+90h] [rbp-70h]
  char *v90; // [rsp+98h] [rbp-68h]
  char *v91; // [rsp+A0h] [rbp-60h]
  char *v92; // [rsp+A8h] [rbp-58h]
  char *v93; // [rsp+B0h] [rbp-50h]
  char *v94; // [rsp+B8h] [rbp-48h]
  char *v95; // [rsp+C0h] [rbp-40h]
  char *v96; // [rsp+C8h] [rbp-38h]
  char *v97; // [rsp+D0h] [rbp-30h]
  char *v98; // [rsp+D8h] [rbp-28h]
  char *v99; // [rsp+E0h] [rbp-20h]
  char *v100; // [rsp+E8h] [rbp-18h]
  char *v101; // [rsp+F0h] [rbp-10h]
  char *v102; // [rsp+F8h] [rbp-8h]
  char *v103; // [rsp+100h] [rbp+0h]
  char *v104; // [rsp+108h] [rbp+8h]
  char *v105; // [rsp+110h] [rbp+10h]
  char *v106; // [rsp+118h] [rbp+18h]
  char *v107; // [rsp+120h] [rbp+20h]
  char *v108; // [rsp+128h] [rbp+28h]
  char *v109; // [rsp+130h] [rbp+30h]
  char *v110; // [rsp+138h] [rbp+38h]
  char *v111; // [rsp+140h] [rbp+40h]
  char *v112; // [rsp+148h] [rbp+48h]
  char *v113; // [rsp+150h] [rbp+50h]
  char *v114; // [rsp+158h] [rbp+58h]
  char *v115; // [rsp+160h] [rbp+60h]
  char *v116; // [rsp+168h] [rbp+68h]
  signed __int64 v117; // [rsp+170h] [rbp+70h]
  signed __int64 v118; // [rsp+178h] [rbp+78h]
  signed __int64 v119; // [rsp+180h] [rbp+80h]
  signed __int64 v120; // [rsp+188h] [rbp+88h]
  signed __int64 v121; // [rsp+190h] [rbp+90h]
  char *v122; // [rsp+198h] [rbp+98h]
  char *v123; // [rsp+1A0h] [rbp+A0h]
  char *v124; // [rsp+1A8h] [rbp+A8h]
  char *v125; // [rsp+1B0h] [rbp+B0h]
  char *v126; // [rsp+1B8h] [rbp+B8h]
  char *v127; // [rsp+1C0h] [rbp+C0h]
  char *v128; // [rsp+1C8h] [rbp+C8h]
  char *v129; // [rsp+1D0h] [rbp+D0h]
  char *v130; // [rsp+1D8h] [rbp+D8h]
  int *v131; // [rsp+1E0h] [rbp+E0h]
  int v132[2]; // [rsp+1F0h] [rbp+F0h] BYREF
  int v133; // [rsp+1F8h] [rbp+F8h] BYREF
  int v134; // [rsp+1FCh] [rbp+FCh] BYREF
  int v135; // [rsp+200h] [rbp+100h] BYREF
  int v136; // [rsp+204h] [rbp+104h] BYREF
  int v137; // [rsp+208h] [rbp+108h] BYREF
  int v138; // [rsp+20Ch] [rbp+10Ch] BYREF
  __int64 v139; // [rsp+210h] [rbp+110h] BYREF
  char v140; // [rsp+218h] [rbp+118h] BYREF
  char v141; // [rsp+23Bh] [rbp+13Bh] BYREF
  int v142; // [rsp+23Ch] [rbp+13Ch] BYREF
  __int64 v143; // [rsp+240h] [rbp+140h] BYREF
  __int64 v144; // [rsp+248h] [rbp+148h] BYREF
  __int64 v145; // [rsp+250h] [rbp+150h] BYREF
  char Src; // [rsp+260h] [rbp+160h] BYREF
  char v147; // [rsp+261h] [rbp+161h] BYREF
  char v148; // [rsp+262h] [rbp+162h] BYREF
  char v149[61]; // [rsp+263h] [rbp+163h] BYREF
  char v150; // [rsp+2A0h] [rbp+1A0h] BYREF
  char v151; // [rsp+2A1h] [rbp+1A1h] BYREF
  char v152; // [rsp+2A2h] [rbp+1A2h] BYREF
  char v153; // [rsp+2A3h] [rbp+1A3h] BYREF

  v3 = a3;
  v131 = a1;
  v4 = (char *)a1;
  if ( (unsigned int)a3 > 0x40 )
  {
    v132[0] = 1779033703;
    v5 = &v140;
    v132[1] = -1150833019;
    v6 = 64;
    v133 = 1013904242;
    v134 = -1521486534;
    v135 = 1359893119;
    v136 = -1694144372;
    v137 = 528734635;
    v138 = 1541459225;
    v139 = 0i64;
    do
    {
      *v5++ = 0;
      --v6;
    }
    while ( v6 );
    sub_140005A80(v132, a2, (unsigned int)a3);
    sub_140005890(v132, &v150);
    v7 = 104;
    a1 = v132;
    do
    {
      *(_BYTE *)a1 = 0;
      a1 = (int *)((char *)a1 + 1);
      --v7;
    }
    while ( v7 );
    v8 = 32i64;
    v9 = 1;
    while ( v9 )
    {
      *(&v150 + v8++) = 0;
      v9 = (unsigned __int64)v8 < 0x40;
      if ( v8 >= 64 )
        goto LABEL_9;
    }
    goto LABEL_36;
  }
  if ( a3 > 0 )
    memcpy(&v150, a2, (unsigned int)a3);
  v67 = v3;
  if ( v3 < 64 )
  {
    v68 = (unsigned __int64)v3 < 0x40;
    while ( v68 )
    {
      *(&v150 + v67++) = 0;
      v68 = (unsigned __int64)v67 < 0x40;
      if ( v67 >= 64 )
        goto LABEL_9;
    }
LABEL_36:
    _report_rangecheckfailure(a1);
    JUMPOUT(0x1400051FCi64);
  }
LABEL_9:
  v76 = (_BYTE *)(&v141 - v4);
  v10 = (char *)(&v150 - v4);
  v77 = (char *)((char *)&v142 - v4);
  v11 = (char *)(&Src - v4);
  v12 = v4 + 105;
  v78 = (char *)((char *)&v134 - v4);
  v13 = (char *)(&v151 - v4);
  v14 = (char *)(&v147 - v4);
  v15 = (char *)(&v152 - v4);
  v16 = (char *)(&v148 - v4);
  v79 = (char *)((char *)&v142 + 1 - v4);
  v17 = (char *)(&v153 - v4);
  v18 = (char *)(v149 - v4);
  v80 = (char *)((char *)&v134 + 1 - v4);
  v81 = (char *)((char *)&v142 + 2 - v4);
  v82 = (char *)((char *)&v134 + 2 - v4);
  v83 = (char *)((char *)&v142 + 3 - v4);
  v84 = (char *)((char *)&v134 + 3 - v4);
  v85 = (char *)((char *)&v143 - v4);
  v86 = (char *)((char *)&v135 - v4);
  v87 = (char *)((char *)&v143 + 1 - v4);
  v88 = (char *)((char *)&v135 + 1 - v4);
  v89 = (char *)((char *)&v143 + 2 - v4);
  v90 = (char *)((char *)&v135 + 2 - v4);
  v91 = (char *)((char *)&v143 + 3 - v4);
  v92 = (char *)((char *)&v135 + 3 - v4);
  v93 = (char *)((char *)&v143 + 4 - v4);
  v94 = (char *)((char *)&v136 - v4);
  v95 = (char *)((char *)&v143 + 5 - v4);
  v96 = (char *)((char *)&v136 + 1 - v4);
  v97 = (char *)((char *)&v143 + 6 - v4);
  v98 = (char *)((char *)&v136 + 2 - v4);
  v99 = (char *)((char *)&v143 + 7 - v4);
  v100 = (char *)((char *)&v136 + 3 - v4);
  v101 = (char *)((char *)&v144 - v4);
  v102 = (char *)((char *)&v137 - v4);
  v103 = (char *)((char *)&v144 + 1 - v4);
  v104 = (char *)((char *)&v137 + 1 - v4);
  v105 = (char *)((char *)&v144 + 2 - v4);
  v106 = (char *)((char *)&v137 + 2 - v4);
  v107 = (char *)((char *)&v144 + 3 - v4);
  v108 = (char *)((char *)&v137 + 3 - v4);
  v109 = (char *)((char *)&v144 + 4 - v4);
  v110 = (char *)((char *)&v138 - v4);
  v111 = (char *)((char *)&v144 + 5 - v4);
  v112 = (char *)((char *)&v138 + 1 - v4);
  v113 = (char *)((char *)&v144 + 6 - v4);
  v114 = (char *)((char *)&v138 + 2 - v4);
  v115 = (char *)((char *)&v144 + 7 - v4);
  v116 = (char *)((char *)&v138 + 3 - v4);
  v117 = (char *)&v145 - v4;
  v118 = (char *)&v139 - v4;
  v119 = (char *)&v145 + 1 - v4;
  v120 = (char *)&v139 + 1 - v4;
  v121 = (char *)&v145 + 2 - v4;
  v122 = (char *)((char *)&v139 + 2 - v4);
  v123 = (char *)((char *)&v145 + 3 - v4);
  v124 = (char *)((char *)&v139 + 3 - v4);
  v125 = (char *)((char *)&v145 + 4 - v4);
  v126 = (char *)((char *)&v139 + 4 - v4);
  v127 = (char *)((char *)&v145 + 5 - v4);
  v128 = (char *)((char *)&v139 + 5 - v4);
  v129 = (char *)((char *)&v145 + 6 - v4);
  v19 = (_BYTE *)(&v141 - v4);
  v20 = (char *)((char *)&v139 + 6 - v4);
  v21 = (char *)((char *)&v133 + 3 - v4);
  v22 = 2i64;
  v130 = v20;
  do
  {
    v23 = v10[(_QWORD)v12 - 105];
    *(v12 - 1) = v23 ^ 0x5C;
    v24 = v13[(_QWORD)v12 - 105];
    v11[(_QWORD)v12 - 105] = v23 ^ 0x36;
    v25 = v24 ^ 0x36;
    *v12 = v24 ^ 0x5C;
    v26 = v15[(_QWORD)v12 - 105];
    v14[(_QWORD)v12 - 105] = v25;
    v27 = v26 ^ 0x36;
    v12[1] = v26 ^ 0x5C;
    v28 = v17[(_QWORD)v12 - 105];
    v16[(_QWORD)v12 - 105] = v27;
    v29 = v28 ^ 0x36;
    v12[2] = v28 ^ 0x5C;
    v30 = v19[(_QWORD)v12];
    v18[(_QWORD)v12 - 105] = v29;
    v21[(_QWORD)v12] = v30 ^ 0x36;
    v12[3] = v30 ^ 0x5C;
    v31 = v77[(_QWORD)v12];
    v12[4] = v31 ^ 0x5C;
    v78[(_QWORD)v12] = v31 ^ 0x36;
    v32 = v79[(_QWORD)v12];
    v12[5] = v32 ^ 0x5C;
    v80[(_QWORD)v12] = v32 ^ 0x36;
    v33 = v81[(_QWORD)v12];
    v12[6] = v33 ^ 0x5C;
    v82[(_QWORD)v12] = v33 ^ 0x36;
    v34 = v83[(_QWORD)v12];
    v12[7] = v34 ^ 0x5C;
    v84[(_QWORD)v12] = v34 ^ 0x36;
    v35 = v85[(_QWORD)v12];
    v12[8] = v35 ^ 0x5C;
    v86[(_QWORD)v12] = v35 ^ 0x36;
    v36 = v87[(_QWORD)v12];
    v88[(_QWORD)v12] = v36 ^ 0x36;
    v12[9] = v36 ^ 0x5C;
    v37 = v89[(_QWORD)v12];
    v12[10] = v37 ^ 0x5C;
    v90[(_QWORD)v12] = v37 ^ 0x36;
    v38 = v91[(_QWORD)v12];
    v12[11] = v38 ^ 0x5C;
    v92[(_QWORD)v12] = v38 ^ 0x36;
    v39 = v93[(_QWORD)v12];
    v12[12] = v39 ^ 0x5C;
    v94[(_QWORD)v12] = v39 ^ 0x36;
    v40 = v95[(_QWORD)v12];
    v12[13] = v40 ^ 0x5C;
    v96[(_QWORD)v12] = v40 ^ 0x36;
    v41 = v97[(_QWORD)v12];
    v12[14] = v41 ^ 0x5C;
    v98[(_QWORD)v12] = v41 ^ 0x36;
    v42 = v99[(_QWORD)v12];
    v12[15] = v42 ^ 0x5C;
    v100[(_QWORD)v12] = v42 ^ 0x36;
    v43 = v101[(_QWORD)v12];
    v12[16] = v43 ^ 0x5C;
    v102[(_QWORD)v12] = v43 ^ 0x36;
    v44 = v103[(_QWORD)v12];
    v12[17] = v44 ^ 0x5C;
    v104[(_QWORD)v12] = v44 ^ 0x36;
    v45 = v105[(_QWORD)v12];
    v12[18] = v45 ^ 0x5C;
    v106[(_QWORD)v12] = v45 ^ 0x36;
    v46 = v107[(_QWORD)v12];
    v12[19] = v46 ^ 0x5C;
    v108[(_QWORD)v12] = v46 ^ 0x36;
    v47 = v109[(_QWORD)v12] ^ 0x36;
    v12[20] = v109[(_QWORD)v12] ^ 0x5C;
    v110[(_QWORD)v12] = v47;
    v48 = v111[(_QWORD)v12];
    v12[21] = v48 ^ 0x5C;
    v112[(_QWORD)v12] = v48 ^ 0x36;
    v49 = v113[(_QWORD)v12];
    v12[22] = v49 ^ 0x5C;
    v114[(_QWORD)v12] = v49 ^ 0x36;
    v50 = v115[(_QWORD)v12];
    v12[23] = v50 ^ 0x5C;
    v116[(_QWORD)v12] = v50 ^ 0x36;
    v51 = v12[v117];
    v12[24] = v51 ^ 0x5C;
    v12[v118] = v51 ^ 0x36;
    v52 = v12[v119];
    v12[25] = v52 ^ 0x5C;
    v12[v120] = v52 ^ 0x36;
    v53 = v12[v121];
    v12[26] = v53 ^ 0x5C;
    v122[(_QWORD)v12] = v53 ^ 0x36;
    v54 = v123[(_QWORD)v12];
    v12[27] = v54 ^ 0x5C;
    v124[(_QWORD)v12] = v54 ^ 0x36;
    v55 = v125[(_QWORD)v12];
    v12[28] = v55 ^ 0x5C;
    v126[(_QWORD)v12] = v55 ^ 0x36;
    v56 = v127[(_QWORD)v12];
    v12[29] = v56 ^ 0x5C;
    v128[(_QWORD)v12] = v56 ^ 0x36;
    v57 = v129[(_QWORD)v12];
    v130[(_QWORD)v12] = v57 ^ 0x36;
    v19 = v76;
    v12[30] = v57 ^ 0x5C;
    v12 += 32;
    --v22;
  }
  while ( v22 );
  v58 = 64;
  v59 = 64;
  *v131 = 1779033703;
  v60 = v131 + 10;
  v131[1] = -1150833019;
  v131[2] = 1013904242;
  v131[3] = -1521486534;
  v131[4] = 1359893119;
  v131[5] = -1694144372;
  v131[6] = 528734635;
  v131[7] = 1541459225;
  *((_QWORD *)v131 + 4) = 0i64;
  do
  {
    *v60++ = 0;
    --v59;
  }
  while ( v59 );
  v61 = v131[8];
  p_Src = &Src;
  *((_QWORD *)v131 + 4) += 64i64;
  v63 = v61 & 0x3F;
  v64 = 64;
  v65 = v63;
  if ( !(_DWORD)v63 )
    goto LABEL_26;
  v66 = 64 - v63;
  if ( (unsigned int)(64 - v63) > 0x40 )
  {
    *((_BYTE *)v131 + v63 + 40) = Src;
    *((_BYTE *)v131 + (unsigned int)(v63 + 1) + 40) = v147;
    *((_BYTE *)v131 + (unsigned int)(v63 + 2) + 40) = v148;
    *((_BYTE *)v131 + (unsigned int)(v63 + 3) + 40) = v149[0];
    *((_BYTE *)v131 + (unsigned int)(v63 + 4) + 40) = v149[1];
    *((_BYTE *)v131 + (unsigned int)(v63 + 5) + 40) = v149[2];
    *((_BYTE *)v131 + (unsigned int)(v63 + 6) + 40) = v149[3];
    *((_BYTE *)v131 + (unsigned int)(v63 + 7) + 40) = v149[4];
    *((_BYTE *)v131 + (unsigned int)(v63 + 8) + 40) = v149[5];
    *((_BYTE *)v131 + (unsigned int)(v63 + 9) + 40) = v149[6];
    *((_BYTE *)v131 + (unsigned int)(v63 + 10) + 40) = v149[7];
    *((_BYTE *)v131 + (unsigned int)(v63 + 11) + 40) = v149[8];
    *((_BYTE *)v131 + (unsigned int)(v63 + 12) + 40) = v149[9];
    *((_BYTE *)v131 + (unsigned int)(v63 + 13) + 40) = v149[10];
    *((_BYTE *)v131 + (unsigned int)(v63 + 14) + 40) = v149[11];
    *((_BYTE *)v131 + (unsigned int)(v63 + 15) + 40) = v149[12];
    *((_BYTE *)v131 + (unsigned int)(v63 + 16) + 40) = v149[13];
    *((_BYTE *)v131 + (unsigned int)(v63 + 17) + 40) = v149[14];
    *((_BYTE *)v131 + (unsigned int)(v63 + 18) + 40) = v149[15];
    *((_BYTE *)v131 + (unsigned int)(v63 + 19) + 40) = v149[16];
    *((_BYTE *)v131 + (unsigned int)(v63 + 20) + 40) = v149[17];
    *((_BYTE *)v131 + (unsigned int)(v63 + 21) + 40) = v149[18];
    *((_BYTE *)v131 + (unsigned int)(v63 + 22) + 40) = v149[19];
    *((_BYTE *)v131 + (unsigned int)(v63 + 23) + 40) = v149[20];
    *((_BYTE *)v131 + (unsigned int)(v63 + 24) + 40) = v149[21];
    *((_BYTE *)v131 + (unsigned int)(v63 + 25) + 40) = v149[22];
    *((_BYTE *)v131 + (unsigned int)(v63 + 26) + 40) = v149[23];
    *((_BYTE *)v131 + (unsigned int)(v63 + 27) + 40) = v149[24];
    *((_BYTE *)v131 + (unsigned int)(v63 + 28) + 40) = v149[25];
    *((_BYTE *)v131 + (unsigned int)(v63 + 29) + 40) = v149[26];
    *((_BYTE *)v131 + (unsigned int)(v63 + 30) + 40) = v149[27];
    *((_BYTE *)v131 + (unsigned int)(v63 + 31) + 40) = v149[28];
    *((_BYTE *)v131 + (unsigned int)(v63 + 32) + 40) = v149[29];
    *((_BYTE *)v131 + (unsigned int)(v63 + 33) + 40) = v149[30];
    *((_BYTE *)v131 + (unsigned int)(v63 + 34) + 40) = v149[31];
    *((_BYTE *)v131 + (unsigned int)(v63 + 35) + 40) = v149[32];
    *((_BYTE *)v131 + (unsigned int)(v63 + 36) + 40) = v149[33];
    *((_BYTE *)v131 + (unsigned int)(v63 + 37) + 40) = v149[34];
    *((_BYTE *)v131 + (unsigned int)(v63 + 38) + 40) = v149[35];
    *((_BYTE *)v131 + (unsigned int)(v63 + 39) + 40) = v149[36];
    *((_BYTE *)v131 + (unsigned int)(v63 + 40) + 40) = v149[37];
    *((_BYTE *)v131 + (unsigned int)(v63 + 41) + 40) = v149[38];
    *((_BYTE *)v131 + (unsigned int)(v63 + 42) + 40) = v149[39];
    *((_BYTE *)v131 + (unsigned int)(v63 + 43) + 40) = v149[40];
    *((_BYTE *)v131 + (unsigned int)(v63 + 44) + 40) = v149[41];
    *((_BYTE *)v131 + (unsigned int)(v63 + 45) + 40) = v149[42];
    *((_BYTE *)v131 + (unsigned int)(v63 + 46) + 40) = v149[43];
    *((_BYTE *)v131 + (unsigned int)(v63 + 47) + 40) = v149[44];
    *((_BYTE *)v131 + (unsigned int)(v63 + 48) + 40) = v149[45];
    *((_BYTE *)v131 + (unsigned int)(v63 + 49) + 40) = v149[46];
    *((_BYTE *)v131 + (unsigned int)(v63 + 50) + 40) = v149[47];
    *((_BYTE *)v131 + (unsigned int)(v63 + 51) + 40) = v149[48];
    *((_BYTE *)v131 + (unsigned int)(v63 + 52) + 40) = v149[49];
    *((_BYTE *)v131 + (unsigned int)(v63 + 53) + 40) = v149[50];
    *((_BYTE *)v131 + (unsigned int)(v63 + 54) + 40) = v149[51];
    *((_BYTE *)v131 + (unsigned int)(v63 + 55) + 40) = v149[52];
    *((_BYTE *)v131 + (unsigned int)(v63 + 56) + 40) = v149[53];
    *((_BYTE *)v131 + (unsigned int)(v63 + 57) + 40) = v149[54];
    *((_BYTE *)v131 + (unsigned int)(v63 + 58) + 40) = v149[55];
    *((_BYTE *)v131 + (unsigned int)(v63 + 59) + 40) = v149[56];
    *((_BYTE *)v131 + (unsigned int)(v63 + 60) + 40) = v149[57];
    *((_BYTE *)v131 + (unsigned int)(v63 + 61) + 40) = v149[58];
    *((_BYTE *)v131 + (unsigned int)(v63 + 62) + 40) = v149[59];
    *((_BYTE *)v131 + (unsigned int)(v63 + 63) + 40) = v149[60];
    goto LABEL_31;
  }
  v69 = v66;
  if ( v66 )
    memcpy((char *)v131 + (unsigned int)v63 + 40, &Src, v66);
  sub_140005200(v131, v131 + 10);
  p_Src = &Src + v69;
  v64 = v65;
  if ( v65 >= 0x40 )
  {
LABEL_26:
    v70 = (unsigned __int64)v64 >> 6;
    do
    {
      sub_140005200(v131, p_Src);
      p_Src += 64;
      v64 -= 64;
      --v70;
    }
    while ( v70 );
  }
  if ( v64 )
  {
    v71 = (char *)v131 - p_Src;
    v72 = v64;
    do
    {
      p_Src[v71 + 40] = *p_Src;
      ++p_Src;
      --v72;
    }
    while ( v72 );
  }
LABEL_31:
  v73 = &v150;
  v74 = 64;
  do
  {
    *v73++ = 0;
    --v74;
  }
  while ( v74 );
  result = &Src;
  do
  {
    *result++ = 0;
    --v58;
  }
  while ( v58 );
  return result;
}


// --- Function: sub_140005200 ---
__int64 __fastcall sub_140005200(int *a1, unsigned __int8 *a2)
{
  int v3; // ecx
  int v4; // eax
  int v5; // ecx
  int v6; // eax
  int v7; // ecx
  int v8; // eax
  int v9; // ecx
  int v10; // eax
  int v11; // ecx
  int v12; // eax
  int v13; // ecx
  int v14; // eax
  int v15; // ebp
  int v16; // ecx
  int v17; // eax
  int v18; // ecx
  int v19; // eax
  int v20; // ecx
  int v21; // eax
  int v22; // ecx
  int v23; // eax
  int v24; // ecx
  int v25; // eax
  int v26; // ecx
  int v27; // eax
  int v28; // ebp
  __int64 v29; // r12
  unsigned int v30; // ebp
  int v31; // ecx
  int *v32; // rax
  unsigned int v33; // er9
  unsigned int v34; // er10
  unsigned int v35; // esi
  unsigned int v36; // er11
  unsigned int v37; // edi
  unsigned int v38; // er14
  unsigned int v39; // er9
  unsigned int v40; // er10
  int v41; // ebx
  unsigned int v42; // er9
  unsigned int v43; // ebx
  unsigned int v44; // er11
  unsigned int v45; // er10
  int v46; // edx
  unsigned int v47; // ebx
  unsigned int v48; // er11
  int v49; // edx
  int v50; // ebx
  int v51; // er11
  unsigned int v52; // er10
  int v53; // er9
  int v54; // er14
  int v55; // ebp
  int v56; // esi
  int v57; // edi
  int v58; // er8
  int v59; // eax
  int v60; // ecx
  int v61; // er8
  int v62; // eax
  int v63; // ecx
  int v64; // er8
  int v65; // eax
  int v66; // ecx
  int v67; // er8
  __int64 result; // rax
  int v69; // [rsp+0h] [rbp-138h]
  int v70; // [rsp+4h] [rbp-134h]
  int v71; // [rsp+8h] [rbp-130h]
  int v72[11]; // [rsp+Ch] [rbp-12Ch]
  int v73[50]; // [rsp+38h] [rbp-100h] BYREF

  v3 = a2[5] | (a2[4] << 8);
  v69 = a2[3] | ((a2[2] | ((a2[1] | (*a2 << 8)) << 8)) << 8);
  v4 = a2[9];
  v70 = a2[7] | ((a2[6] | (v3 << 8)) << 8);
  v5 = a2[11] | ((a2[10] | ((v4 | (a2[8] << 8)) << 8)) << 8);
  v6 = a2[13];
  v71 = v5;
  v7 = a2[15] | ((a2[14] | ((v6 | (a2[12] << 8)) << 8)) << 8);
  v8 = a2[17];
  v72[0] = v7;
  v9 = a2[19] | ((a2[18] | ((v8 | (a2[16] << 8)) << 8)) << 8);
  v10 = a2[21];
  v72[1] = v9;
  v11 = a2[23] | ((a2[22] | ((v10 | (a2[20] << 8)) << 8)) << 8);
  v12 = a2[25];
  v72[2] = v11;
  v13 = a2[27] | ((a2[26] | ((v12 | (a2[24] << 8)) << 8)) << 8);
  v14 = a2[29];
  v72[3] = v13;
  v15 = a2[56] << 8;
  v16 = a2[31] | ((a2[30] | ((v14 | (a2[28] << 8)) << 8)) << 8);
  v17 = a2[33];
  v72[4] = v16;
  v18 = a2[35] | ((a2[34] | ((v17 | (a2[32] << 8)) << 8)) << 8);
  v19 = a2[37];
  v72[5] = v18;
  v20 = a2[39] | ((a2[38] | ((v19 | (a2[36] << 8)) << 8)) << 8);
  v21 = a2[41];
  v72[6] = v20;
  v22 = a2[43] | ((a2[42] | ((v21 | (a2[40] << 8)) << 8)) << 8);
  v23 = a2[45];
  v72[7] = v22;
  v24 = a2[47] | ((a2[46] | ((v23 | (a2[44] << 8)) << 8)) << 8);
  v25 = a2[49];
  v72[8] = v24;
  v26 = a2[51] | ((a2[50] | ((v25 | (a2[48] << 8)) << 8)) << 8);
  v27 = a2[53];
  v72[9] = v26;
  v28 = a2[57] | v15;
  v72[10] = a2[55] | ((a2[54] | ((v27 | (a2[52] << 8)) << 8)) << 8);
  v29 = 6i64;
  v30 = a2[59] | ((a2[58] | (v28 << 8)) << 8);
  v31 = a2[61] | (a2[60] << 8);
  v73[0] = v30;
  v32 = v73;
  v73[1] = a2[63] | ((a2[62] | (v31 << 8)) << 8);
  do
  {
    v33 = *(v32 - 13);
    v34 = *(v32 - 12);
    v35 = v32[1];
    v36 = *(v32 - 11);
    v37 = *(v32 - 10);
    v38 = *(v32 - 5)
        + *(v32 - 14)
        + ((v30 >> 10) ^ __ROR4__(v30, 17) ^ __ROR4__(v30, 19))
        + ((v33 >> 3) ^ __ROR4__(v33, 7) ^ __ROR4__(v33, 18));
    v32[2] = v38;
    v39 = *(v32 - 4)
        + ((v34 >> 3) ^ __ROR4__(v34, 7) ^ __ROR4__(v34, 18))
        + ((v35 >> 10) ^ __ROR4__(v35, 17) ^ __ROR4__(v35, 19))
        + v33;
    v32[3] = v39;
    v40 = *(v32 - 3)
        + ((v36 >> 3) ^ __ROR4__(v36, 7) ^ __ROR4__(v36, 18))
        + ((v38 >> 10) ^ __ROR4__(v38, 17) ^ __ROR4__(v38, 19))
        + v34;
    v32[4] = v40;
    v41 = ((v37 >> 3) ^ __ROR4__(v37, 7) ^ __ROR4__(v37, 18)) + ((v39 >> 10) ^ __ROR4__(v39, 17) ^ __ROR4__(v39, 19));
    v42 = *(v32 - 8);
    v43 = v36 + *(v32 - 2) + v41;
    v44 = *(v32 - 9);
    v32[5] = v43;
    v45 = v37
        + *(v32 - 1)
        + ((v44 >> 3) ^ __ROR4__(v44, 7) ^ __ROR4__(v44, 18))
        + (__ROR4__(v40, 17) ^ __ROR4__(v40, 19) ^ (v40 >> 10));
    v32[6] = v45;
    v46 = (v43 >> 10) ^ __ROR4__(v43, 17) ^ __ROR4__(v43, 19);
    v47 = *(v32 - 7);
    v48 = v30 + v46 + ((v42 >> 3) ^ __ROR4__(v42, 7) ^ __ROR4__(v42, 18)) + v44;
    v32[7] = v48;
    v49 = ((unsigned int)*(v32 - 6) >> 3) ^ __ROR4__(*(v32 - 6), 7) ^ __ROR4__(*(v32 - 6), 18);
    v30 = v35
        + v42
        + ((v47 >> 3) ^ __ROR4__(v47, 7) ^ __ROR4__(v47, 18))
        + ((v45 >> 10) ^ __ROR4__(v45, 17) ^ __ROR4__(v45, 19));
    v32[8] = v30;
    v32[9] = v47 + v38 + ((v48 >> 10) ^ __ROR4__(v48, 17) ^ __ROR4__(v48, 19)) + v49;
    v32 += 8;
    --v29;
  }
  while ( v29 );
  v50 = *a1;
  v51 = a1[1];
  v52 = a1[2];
  v53 = a1[3];
  v54 = a1[4];
  v55 = a1[5];
  v56 = a1[6];
  v57 = a1[7];
  do
  {
    v58 = v57
        + *(int *)((char *)&v69 + v29)
        + *(_DWORD *)((char *)&unk_1400108E0 + v29)
        + (v54 & v55 ^ v56 & ~v54)
        + (__ROR4__(v54, 6) ^ __ROR4__(v54, 11) ^ __ROR4__(v54, 25));
    v57 = v58 + v53;
    v59 = __ROR4__(v58 + v53, 11);
    v60 = v55 & ~(v58 + v53);
    v53 = (v50 & v51 ^ v52 & (v50 ^ v51)) + (__ROR4__(v50, 2) ^ __ROR4__(v50, 13) ^ __ROR4__(v50, 22)) + v58;
    v61 = v56
        + *(int *)((char *)&v70 + v29)
        + *(_DWORD *)((char *)&unk_1400108E0 + v29 + 4)
        + (v57 & v54 ^ v60)
        + (__ROR4__(v57, 6) ^ v59 ^ __ROR4__(v57, 25));
    v56 = v61 + v52;
    v62 = __ROR4__(v61 + v52, 11);
    v63 = ~(v61 + v52);
    v52 = (v53 & v50 ^ v51 & (v53 ^ v50)) + (__ROR4__(v53, 2) ^ __ROR4__(v53, 13) ^ __ROR4__(v53, 22)) + v61;
    v64 = v55
        + *(int *)((char *)&v72[-1] + v29)
        + *(_DWORD *)((char *)&unk_1400108E0 + v29 + 8)
        + (v56 & v57 ^ v54 & v63)
        + (__ROR4__(v56, 6) ^ v62 ^ __ROR4__(v56, 25));
    v55 = v64 + v51;
    v65 = __ROR4__(v64 + v51, 11);
    v66 = v57 & ~(v64 + v51);
    v51 = (v52 & v53 ^ v50 & (v52 ^ v53)) + (__ROR4__(v52, 2) ^ __ROR4__(v52, 13) ^ __ROR4__(v52, 22)) + v64;
    v67 = v54
        + *(int *)((char *)v72 + v29)
        + *(_DWORD *)((char *)&unk_1400108E0 + v29 + 12)
        + (v55 & v56 ^ v66)
        + (__ROR4__(v55, 6) ^ v65 ^ __ROR4__(v55, 25));
    result = v51 & v52;
    v54 = v67 + v50;
    v29 += 16i64;
    v50 = (result ^ v53 & (v51 ^ v52)) + (__ROR4__(v51, 2) ^ __ROR4__(v51, 13) ^ __ROR4__(v51, 22)) + v67;
  }
  while ( v29 < 256 );
  *a1 += v50;
  a1[1] += v51;
  a1[2] += v52;
  a1[3] += v53;
  a1[4] += v54;
  a1[5] += v55;
  a1[6] += v56;
  a1[7] += v57;
  return result;
}


// --- Function: sub_140005890 ---
__int64 __fastcall sub_140005890(__int64 a1, _BYTE *a2)
{
  __int64 v4; // rsi
  __int64 v5; // r8
  unsigned int v6; // er8
  __int64 result; // rax

  v4 = 8i64 * *(_QWORD *)(a1 + 32);
  v5 = *(_QWORD *)(a1 + 32) & 0x3Fi64;
  *(_BYTE *)(v5 + a1 + 40) = 0x80;
  v6 = v5 + 1;
  if ( v6 > 0x38 )
  {
    if ( v6 < 0x40 )
      memset((void *)(a1 + v6 + 40i64), 0, 64 - v6);
    sub_140005200((int *)a1, (unsigned __int8 *)(a1 + 40));
    v6 = 0;
    goto LABEL_6;
  }
  if ( v6 < 0x38 )
LABEL_6:
    memset((void *)(a1 + v6 + 40i64), 0, 56 - v6);
  *(_BYTE *)(a1 + 96) = HIBYTE(v4);
  *(_BYTE *)(a1 + 97) = BYTE6(v4);
  *(_BYTE *)(a1 + 98) = BYTE5(v4);
  *(_BYTE *)(a1 + 99) = BYTE4(v4);
  *(_BYTE *)(a1 + 100) = BYTE3(v4);
  *(_BYTE *)(a1 + 101) = BYTE2(v4);
  *(_BYTE *)(a1 + 102) = BYTE1(v4);
  *(_BYTE *)(a1 + 103) = v4;
  sub_140005200((int *)a1, (unsigned __int8 *)(a1 + 40));
  *a2 = *(_BYTE *)(a1 + 3);
  a2[1] = *(_BYTE *)(a1 + 2);
  a2[2] = BYTE1(*(_DWORD *)a1);
  a2[3] = *(_BYTE *)a1;
  a2[4] = *(_BYTE *)(a1 + 7);
  a2[5] = *(_BYTE *)(a1 + 6);
  a2[6] = BYTE1(*(_DWORD *)(a1 + 4));
  a2[7] = *(_BYTE *)(a1 + 4);
  a2[8] = *(_BYTE *)(a1 + 11);
  a2[9] = *(_BYTE *)(a1 + 10);
  a2[10] = BYTE1(*(_DWORD *)(a1 + 8));
  a2[11] = *(_BYTE *)(a1 + 8);
  a2[12] = *(_BYTE *)(a1 + 15);
  a2[13] = *(_BYTE *)(a1 + 14);
  a2[14] = BYTE1(*(_DWORD *)(a1 + 12));
  a2[15] = *(_BYTE *)(a1 + 12);
  a2[16] = *(_BYTE *)(a1 + 19);
  a2[17] = *(_BYTE *)(a1 + 18);
  a2[18] = BYTE1(*(_DWORD *)(a1 + 16));
  a2[19] = *(_BYTE *)(a1 + 16);
  a2[20] = *(_BYTE *)(a1 + 23);
  a2[21] = *(_BYTE *)(a1 + 22);
  a2[22] = BYTE1(*(_DWORD *)(a1 + 20));
  a2[23] = *(_BYTE *)(a1 + 20);
  a2[24] = *(_BYTE *)(a1 + 27);
  a2[25] = *(_BYTE *)(a1 + 26);
  a2[26] = BYTE1(*(_DWORD *)(a1 + 24));
  a2[27] = *(_BYTE *)(a1 + 24);
  a2[28] = *(_BYTE *)(a1 + 31);
  a2[29] = *(_BYTE *)(a1 + 30);
  a2[30] = BYTE1(*(_DWORD *)(a1 + 28));
  result = *(unsigned __int8 *)(a1 + 28);
  a2[31] = result;
  return result;
}


// --- Function: sub_140005A80 ---
__int64 __fastcall sub_140005A80(__int64 a1, unsigned __int8 *a2, unsigned int a3)
{
  __int64 v3; // rdi
  int v5; // er8
  int v7; // er8
  unsigned int v8; // edx
  unsigned int v9; // ebp
  __int64 result; // rax
  __int64 v11; // rcx
  unsigned __int8 *v12; // r9
  __int64 v13; // rcx
  unsigned __int64 v14; // rbp
  __int64 v15; // rsi
  __int64 v16; // rcx

  if ( a3 )
  {
    v3 = a3;
    v5 = *(_DWORD *)(a1 + 32);
    *(_QWORD *)(a1 + 32) += v3;
    v7 = v5 & 0x3F;
    if ( v7 )
    {
      v8 = 0;
      v9 = 64 - v7;
      if ( (unsigned int)v3 < 64 - v7 )
      {
        do
        {
          result = *a2;
          v11 = v8 + v7;
          ++v8;
          *(_BYTE *)(v11 + a1 + 40) = result;
          ++a2;
        }
        while ( v8 < (unsigned int)v3 );
        return result;
      }
      if ( v9 )
      {
        v12 = a2;
        do
        {
          v13 = v8 + v7;
          ++v8;
          *(_BYTE *)(v13 + a1 + 40) = *v12++;
        }
        while ( v8 < v9 );
      }
      sub_140005200((int *)a1, (unsigned __int8 *)(a1 + 40));
      result = v9;
      a2 += v9;
      LODWORD(v3) = v3 - v9;
    }
    if ( (unsigned int)v3 >= 0x40 )
    {
      v14 = (unsigned __int64)(unsigned int)v3 >> 6;
      do
      {
        result = sub_140005200((int *)a1, a2);
        a2 += 64;
        LODWORD(v3) = v3 - 64;
        --v14;
      }
      while ( v14 );
    }
    if ( (_DWORD)v3 )
    {
      v15 = a1 - (_QWORD)a2;
      v16 = (unsigned int)v3;
      do
      {
        result = *a2;
        (a2++)[v15 + 40] = result;
        --v16;
      }
      while ( v16 );
    }
  }
  return result;
}


// --- Function: sub_140005B80 ---
__int64 __fastcall sub_140005B80(__int64 a1, int a2)
{
  __int64 v2; // rdi
  __int64 v5; // rdx
  unsigned __int8 *v6; // rcx
  unsigned __int8 *v7; // rcx
  unsigned __int64 v8; // rax
  __int64 result; // rax

  v2 = -1i64;
  *(_DWORD *)(a1 + 2004) = *(_DWORD *)a1;
  *(_DWORD *)(a1 + 2008) = *(_DWORD *)(a1 + 1516);
  v5 = -1i64;
  *(_DWORD *)(a1 + 2012) = *(_DWORD *)(a1 + 1600);
  *(_DWORD *)(a1 + 2016) = *(_DWORD *)(a1 + 2084);
  *(_DWORD *)(a1 + 2020) = *(_DWORD *)(a1 + 2088);
  *(_DWORD *)(a1 + 2024) = *(_DWORD *)(a1 + 2228);
  *(_DWORD *)(a1 + 2028) = *(_DWORD *)(a1 + 2252);
  *(_DWORD *)(a1 + 2000) = 1128418354;
  v6 = (unsigned __int8 *)(a1 + 2092);
  do
    ++v5;
  while ( v6[v5] );
  *(_QWORD *)(a1 + 2032) = sub_140001C00(v6, v5);
  v7 = (unsigned __int8 *)(a1 + 2108);
  do
    ++v2;
  while ( v7[v2] );
  v8 = sub_140001C00(v7, v2);
  ++*(_QWORD *)(a1 + 2048);
  *(_QWORD *)(a1 + 2040) = v8;
  *(_QWORD *)(a1 + 2056) = *(_QWORD *)(a1 + 1928);
  *(_QWORD *)(a1 + 2064) = *(_QWORD *)(a1 + 1952);
  result = sub_140005CB0(a1 + 2000);
  *(_QWORD *)(a1 + 2072) = result;
  if ( a2 && *(_DWORD *)(a1 + 2080) )
  {
    if ( *(_DWORD *)(a1 + 1920) )
      return sub_14000B690(a1 + 1904);
  }
  return result;
}


// --- Function: sub_140005CB0 ---
unsigned __int64 __fastcall sub_140005CB0(unsigned int *a1)
{
  unsigned __int64 v2; // r8
  unsigned __int64 v3; // rcx
  unsigned __int64 v4; // rcx
  unsigned __int64 v5; // rcx
  unsigned __int64 v6; // rcx
  unsigned __int64 v7; // rcx
  unsigned __int64 v8; // rcx
  unsigned __int64 v9; // rcx
  unsigned __int64 v10; // rcx
  unsigned __int64 v11; // rcx
  unsigned __int64 v12; // rcx
  unsigned __int64 v13; // rcx
  unsigned __int64 v14; // rcx
  unsigned __int64 v15; // rcx

  v2 = 0x94D049BB133111EBui64
     * ((0xBF58476D1CE4E5B9ui64 * (*a1 ^ 0xC0DEC0FFEE123789ui64 ^ ((*a1 ^ 0xC0DEC0FFEE123789ui64) >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (*a1 ^ 0xC0DEC0FFEE123789ui64 ^ ((*a1 ^ 0xC0DEC0FFEE123789ui64) >> 30))) >> 27));
  v3 = v2 ^ (v2 >> 31) ^ a1[1];
  v4 = (0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v3 ^ (v3 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v3 ^ (v3 >> 30))) >> 27))) ^ ((0x94D049BB133111EBui64 * ((0xBF58476D1CE4E5B9ui64 * (v3 ^ (v3 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v3 ^ (v3 >> 30))) >> 27))) >> 31) ^ a1[2];
  v5 = (0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v4 ^ (v4 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v4 ^ (v4 >> 30))) >> 27))) ^ ((0x94D049BB133111EBui64 * ((0xBF58476D1CE4E5B9ui64 * (v4 ^ (v4 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v4 ^ (v4 >> 30))) >> 27))) >> 31) ^ a1[3];
  v6 = (0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v5 ^ (v5 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v5 ^ (v5 >> 30))) >> 27))) ^ ((0x94D049BB133111EBui64 * ((0xBF58476D1CE4E5B9ui64 * (v5 ^ (v5 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v5 ^ (v5 >> 30))) >> 27))) >> 31) ^ a1[4];
  v7 = (0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v6 ^ (v6 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v6 ^ (v6 >> 30))) >> 27))) ^ ((0x94D049BB133111EBui64 * ((0xBF58476D1CE4E5B9ui64 * (v6 ^ (v6 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v6 ^ (v6 >> 30))) >> 27))) >> 31) ^ a1[5];
  v8 = (0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v7 ^ (v7 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v7 ^ (v7 >> 30))) >> 27))) ^ ((0x94D049BB133111EBui64 * ((0xBF58476D1CE4E5B9ui64 * (v7 ^ (v7 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v7 ^ (v7 >> 30))) >> 27))) >> 31) ^ a1[6];
  v9 = (0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v8 ^ (v8 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v8 ^ (v8 >> 30))) >> 27))) ^ ((0x94D049BB133111EBui64 * ((0xBF58476D1CE4E5B9ui64 * (v8 ^ (v8 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v8 ^ (v8 >> 30))) >> 27))) >> 31) ^ a1[7];
  v10 = 0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (v9 ^ (v9 >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (v9 ^ (v9 >> 30))) >> 27));
  v11 = 0xBF58476D1CE4E5B9ui64
      * (v10 ^ *((_QWORD *)a1 + 4) ^ (v10 >> 31) ^ ((v10 ^ *((_QWORD *)a1 + 4) ^ (v10 >> 31)) >> 30));
  v12 = 0xBF58476D1CE4E5B9ui64
      * ((0x94D049BB133111EBui64 * (v11 ^ (v11 >> 27))) ^ *((_QWORD *)a1 + 5) ^ ((0x94D049BB133111EBui64
                                                                                * (v11 ^ (v11 >> 27))) >> 31) ^ (((0x94D049BB133111EBui64 * (v11 ^ (v11 >> 27))) ^ *((_QWORD *)a1 + 5) ^ ((0x94D049BB133111EBui64 * (v11 ^ (v11 >> 27))) >> 31)) >> 30));
  v13 = 0xBF58476D1CE4E5B9ui64
      * ((0x94D049BB133111EBui64 * (v12 ^ (v12 >> 27))) ^ *((_QWORD *)a1 + 6) ^ ((0x94D049BB133111EBui64
                                                                                * (v12 ^ (v12 >> 27))) >> 31) ^ (((0x94D049BB133111EBui64 * (v12 ^ (v12 >> 27))) ^ *((_QWORD *)a1 + 6) ^ ((0x94D049BB133111EBui64 * (v12 ^ (v12 >> 27))) >> 31)) >> 30));
  v14 = 0xBF58476D1CE4E5B9ui64
      * ((0x94D049BB133111EBui64 * (v13 ^ (v13 >> 27))) ^ *((_QWORD *)a1 + 7) ^ ((0x94D049BB133111EBui64
                                                                                * (v13 ^ (v13 >> 27))) >> 31) ^ (((0x94D049BB133111EBui64 * (v13 ^ (v13 >> 27))) ^ *((_QWORD *)a1 + 7) ^ ((0x94D049BB133111EBui64 * (v13 ^ (v13 >> 27))) >> 31)) >> 30));
  v15 = 0xBF58476D1CE4E5B9ui64
      * ((0x94D049BB133111EBui64 * (v14 ^ (v14 >> 27))) ^ *((_QWORD *)a1 + 8) ^ ((0x94D049BB133111EBui64
                                                                                * (v14 ^ (v14 >> 27))) >> 31) ^ (((0x94D049BB133111EBui64 * (v14 ^ (v14 >> 27))) ^ *((_QWORD *)a1 + 8) ^ ((0x94D049BB133111EBui64 * (v14 ^ (v14 >> 27))) >> 31)) >> 30));
  return (0x94D049BB133111EBui64 * (v15 ^ (v15 >> 27))) ^ ((0x94D049BB133111EBui64 * (v15 ^ (v15 >> 27))) >> 31) ^ 0x6B2D4C1B9A77E551i64;
}


// --- Function: sub_140005F20 ---
__int64 __fastcall sub_140005F20(__m128i *a1)
{
  int *v2; // rcx
  int v3; // eax
  int v4; // er8
  unsigned int v5; // kr00_4
  unsigned int v6; // ecx
  int v7; // er8
  int v8; // er9
  int *v9; // rcx
  int v10; // er8
  unsigned int v11; // kr04_4
  unsigned int v12; // er9
  int v13; // er8
  __int32 v14; // edx
  __int32 v15; // er8
  unsigned int v16; // er9
  __int32 *v17; // rcx
  __int32 v18; // er8
  __int32 v19; // er8
  unsigned int v20; // er9
  __int32 *v21; // rcx
  __int32 v22; // er8
  __int32 v23; // er8
  unsigned int v24; // er9
  __int32 *v25; // rcx
  __int32 v26; // er8
  __int32 *v27; // rcx
  unsigned int v28; // er9
  __int32 v29; // er8
  __int32 v30; // edx
  __int32 v31; // er8
  unsigned int v32; // er10
  __int32 *v33; // rcx
  __int32 v34; // er9
  __int32 v35; // er8
  unsigned int v36; // er9
  __int32 v37; // er8
  int v38; // er9
  unsigned int v39; // er9
  __int32 v40; // er8
  __int32 v41; // edx
  __int64 v42; // rcx
  __int64 result; // rax
  __m128i si128; // [rsp+0h] [rbp-60h] BYREF
  __m128i v45; // [rsp+10h] [rbp-50h]
  __m128i v46; // [rsp+20h] [rbp-40h]
  __m128i v47; // [rsp+30h] [rbp-30h]
  int v48; // [rsp+40h] [rbp-20h] BYREF
  int v49; // [rsp+44h] [rbp-1Ch]
  int v50; // [rsp+48h] [rbp-18h]
  int v51; // [rsp+4Ch] [rbp-14h]

  v2 = &v48;
  si128 = _mm_load_si128((const __m128i *)&xmmword_140010DE0);
  v3 = 16;
  v45 = _mm_load_si128((const __m128i *)&xmmword_140010DF0);
  v46 = _mm_load_si128((const __m128i *)&xmmword_140010E00);
  v47 = _mm_load_si128((const __m128i *)&xmmword_140010E10);
  do
    *v2++ = v3++;
  while ( v3 < 20 );
  v4 = v51;
  v5 = 1664525 * dword_140483080 + 1013904223;
  v51 = si128.m128i_i32[v5 % 0x14];
  si128.m128i_i32[v5 % 0x14] = v4;
  v6 = 1664525 * v5 + 1013904223;
  v7 = v50;
  v8 = 1664525 * v6 + 1013904223;
  v9 = &si128.m128i_i32[v6 % 0x13];
  v50 = *v9;
  *v9 = v7;
  v10 = v49;
  v11 = v8;
  v12 = 1664525 * v8 + 1013904223;
  v49 = si128.m128i_i32[v11 % 0x12];
  si128.m128i_i32[v11 % 0x12] = v10;
  v13 = v48;
  v48 = si128.m128i_i32[v12 % 0x11];
  si128.m128i_i32[v12 % 0x11] = v13;
  v14 = v47.m128i_i32[3];
  v47.m128i_i32[3] = si128.m128i_i32[(13 * (_BYTE)v12 + 95) & 0xF];
  si128.m128i_i32[(13 * (_BYTE)v12 + 95) & 0xF] = v14;
  v15 = v47.m128i_i32[2];
  LODWORD(v9) = 1664525 * (1664525 * v12 + 1013904223) + 1013904223;
  v16 = 1664525 * (_DWORD)v9 + 1013904223;
  v17 = &si128.m128i_i32[(unsigned int)v9 % 0xF];
  v47.m128i_i32[2] = *v17;
  *v17 = v15;
  v18 = v47.m128i_i32[1];
  v47.m128i_i32[1] = si128.m128i_i32[v16 % 0xE];
  si128.m128i_i32[v16 % 0xE] = v18;
  LODWORD(v17) = 1664525 * v16 + 1013904223;
  v19 = v47.m128i_i32[0];
  v20 = 1664525 * (_DWORD)v17 + 1013904223;
  v21 = &si128.m128i_i32[(unsigned int)v17 % 0xD];
  v47.m128i_i32[0] = *v21;
  *v21 = v19;
  v22 = v46.m128i_i32[3];
  v46.m128i_i32[3] = si128.m128i_i32[v20 % 0xC];
  si128.m128i_i32[v20 % 0xC] = v22;
  LODWORD(v21) = 1664525 * v20 + 1013904223;
  v23 = v46.m128i_i32[2];
  v24 = 1664525 * (_DWORD)v21 + 1013904223;
  v25 = &si128.m128i_i32[(unsigned int)v21 % 0xB];
  v46.m128i_i32[2] = *v25;
  *v25 = v23;
  v26 = v46.m128i_i32[1];
  v27 = &si128.m128i_i32[v24 % 0xA];
  v46.m128i_i32[1] = *v27;
  v28 = 1664525 * v24 + 1013904223;
  *v27 = v26;
  v29 = v46.m128i_i32[0];
  v46.m128i_i32[0] = si128.m128i_i32[v28 % 9];
  si128.m128i_i32[v28 % 9] = v29;
  v30 = v45.m128i_i32[3];
  v45.m128i_i32[3] = si128.m128i_i32[(13 * (_BYTE)v28 + 95) & 7];
  si128.m128i_i32[(13 * (_BYTE)v28 + 95) & 7] = v30;
  v31 = v45.m128i_i32[2];
  LODWORD(v27) = 1664525 * (1664525 * v28 + 1013904223) + 1013904223;
  v32 = 1664525 * (_DWORD)v27 + 1013904223;
  v33 = &si128.m128i_i32[(unsigned int)v27 % 7];
  v45.m128i_i32[2] = *v33;
  *v33 = v31;
  v34 = v45.m128i_i32[1];
  v45.m128i_i32[1] = si128.m128i_i32[v32 % 6];
  si128.m128i_i32[v32 % 6] = v34;
  v35 = v45.m128i_i32[0];
  v36 = 1664525 * v32 + 1013904223;
  v45.m128i_i32[0] = si128.m128i_i32[v36 % 5];
  si128.m128i_i32[v36 % 5] = v35;
  v37 = si128.m128i_i32[3];
  v38 = 1664525 * v36 + 1013904223;
  si128.m128i_i32[3] = si128.m128i_i32[v38 & 3];
  si128.m128i_i32[v38 & 3] = v37;
  v39 = 1664525 * v38 + 1013904223;
  v40 = si128.m128i_i32[2];
  si128.m128i_i32[2] = si128.m128i_i32[v39 % 3];
  si128.m128i_i32[v39 % 3] = v40;
  v41 = si128.m128i_i32[1];
  dword_140483080 = 1664525 * v39 + 1013904223;
  v42 = dword_140483080 & 1;
  si128.m128i_i32[1] = si128.m128i_i32[v42];
  si128.m128i_i32[v42] = v41;
  a1[95] = si128;
  a1[96] = v45;
  a1[97].m128i_i32[0] = v46.m128i_i32[0];
  result = v46.m128i_u32[1];
  a1[97].m128i_i32[1] = v46.m128i_i32[1];
  return result;
}


// --- Function: sub_140006410 ---
int sub_140006410(char *Buffer, char *Format, ...)
{
  _QWORD *v4; // rax
  int result; // eax
  va_list va; // [rsp+60h] [rbp+18h] BYREF

  va_start(va, Format);
  v4 = sub_140001340();
  result = _stdio_common_vsprintf(*v4 | 1i64, Buffer, 0xFFFFFFFFFFFFFFFFui64, Format, 0i64, va);
  if ( result < 0 )
    return -1;
  return result;
}


// --- Function: sub_140006470 ---
char *__fastcall sub_140006470(__int64 a1)
{
  int v1; // esi
  __int128 v3; // xmm0
  __int64 v4; // rax
  int v5; // xmm0_4
  __int64 v6; // rbx
  double Time; // xmm0_8
  __int64 v8; // rbx
  double v9; // xmm1_8
  __int64 v10; // r8
  __int64 v11; // r9
  __int64 v12; // rax
  __int128 v13; // xmm6
  __int64 v14; // xmm7_8
  __int64 v15; // rax
  __int128 v17; // [rsp+20h] [rbp-68h] BYREF
  int v18; // [rsp+30h] [rbp-58h]
  __int128 v19; // [rsp+40h] [rbp-48h] BYREF
  __int64 v20; // [rsp+50h] [rbp-38h]

  v1 = 0;
  if ( *(_DWORD *)(a1 + 1596) )
  {
    v3 = *(_OWORD *)(a1 + 1576);
    v18 = *(_DWORD *)(a1 + 1592);
    v17 = v3;
    UnloadTexture(&v17);
    *(_DWORD *)(a1 + 1596) = 0;
  }
  v4 = *(int *)(a1 + 1516);
  *(_BYTE *)(a1 + 1376) = 0;
  *(_QWORD *)(a1 + 1504) = 0i64;
  v5 = dword_1400109E0[v4];
  v6 = *(int *)(a1 + 4 * v4 + 1520);
  *(_DWORD *)(a1 + 1564) = v5;
  *(_DWORD *)(a1 + 1560) = v5;
  Time = GetTime();
  v8 = 3 * v6;
  v9 = *(float *)(a1 + 1564);
  *(_DWORD *)(a1 + 2632) = 0;
  *(double *)(a1 + 1568) = Time + v9;
  v10 = (__int64)*(&off_140011460 + v8);
  if ( v10 && (v11 = (unsigned int)dword_140011468[2 * v8], (int)v11 > 0) )
  {
    v12 = LoadImageFromMemory(&v17, ".png", v10, v11);
    v13 = *(_OWORD *)v12;
    v14 = *(_QWORD *)(v12 + 16);
    if ( *(_QWORD *)v12 )
    {
      v19 = *(_OWORD *)v12;
      v20 = v14;
      v15 = LoadTextureFromImage(&v17, &v19);
      *(_OWORD *)(a1 + 1576) = *(_OWORD *)v15;
      *(_DWORD *)(a1 + 1592) = *(_DWORD *)(v15 + 16);
      LODWORD(v15) = *(_DWORD *)(a1 + 1576);
      LOBYTE(v1) = (_DWORD)v15 != 0;
      *(_DWORD *)(a1 + 1596) = v1;
      if ( !(_DWORD)v15 )
        *(_DWORD *)(a1 + 2632) = 2;
      v19 = v13;
      v20 = v14;
      UnloadImage(&v19);
    }
    else
    {
      *(_DWORD *)(a1 + 2632) = 1;
    }
  }
  else
  {
    *(_DWORD *)(a1 + 2632) = 3;
  }
  return strncpy((char *)(a1 + 1612), (&off_140011470)[v8], 0x1Fui64);
}


// --- Function: sub_140006640 ---
__int64 __fastcall sub_140006640(__int64 a1)
{
  int v2; // ebx
  __int64 v3; // r8
  __int64 v4; // r9
  __int64 v5; // rax
  __int64 v6; // rdx
  int v7; // eax
  char *v8; // rcx
  char *v9; // rsi
  char v10; // dl
  unsigned int v11; // edi
  int v12; // edx
  unsigned int v13; // er14
  unsigned __int64 v14; // r14
  char *v15; // rax
  __int64 v16; // r8
  __int64 v17; // r9
  __int64 v18; // r8
  __int64 v19; // r9
  _BYTE v21[24]; // [rsp+28h] [rbp-E0h] BYREF
  __int64 v22; // [rsp+48h] [rbp-C0h]
  char v23[136]; // [rsp+50h] [rbp-B8h] BYREF
  char Src[32]; // [rsp+D8h] [rbp-30h] BYREF

  sub_140007110(v21, "CHIBILE-GATE-V1", 15i64);
  v2 = 32;
  v3 = *(unsigned __int16 *)(0x140000006i64 + MEMORY[0x14000003C]);
  v4 = 0x140000000i64 + MEMORY[0x14000003C] + *(unsigned __int16 *)(0x140000014i64 + MEMORY[0x14000003C]);
  if ( *(_WORD *)(0x140000006i64 + MEMORY[0x14000003C]) )
  {
    v5 = 0i64;
    v6 = 0i64;
    while ( (*(_BYTE *)(v6 + v4 + 60) & 0x20) == 0 )
    {
      ++v5;
      v6 += 40i64;
      if ( v5 >= v3 )
        goto LABEL_5;
    }
    sub_140007F00(0x140000000i64 + *(unsigned int *)(v6 + v4 + 36), *(unsigned int *)(v6 + v4 + 32), Src);
  }
  else
  {
LABEL_5:
    v7 = 32;
    v8 = Src;
    do
    {
      *v8++ = 0;
      --v7;
    }
    while ( v7 );
  }
  v9 = Src;
  v10 = v22;
  v11 = 32;
  v22 += 32i64;
  v12 = v10 & 0x3F;
  if ( !v12 )
    goto LABEL_17;
  v13 = 64 - v12;
  if ( (unsigned int)(64 - v12) > 0x20 )
  {
    v23[v12] = Src[0];
    v23[v12 + 1] = Src[1];
    v23[v12 + 2] = Src[2];
    v23[v12 + 3] = Src[3];
    v23[v12 + 4] = Src[4];
    v23[v12 + 5] = Src[5];
    v23[v12 + 6] = Src[6];
    v23[v12 + 7] = Src[7];
    v23[v12 + 8] = Src[8];
    v23[v12 + 9] = Src[9];
    v23[v12 + 10] = Src[10];
    v23[v12 + 11] = Src[11];
    v23[v12 + 12] = Src[12];
    v23[v12 + 13] = Src[13];
    v23[v12 + 14] = Src[14];
    v23[v12 + 15] = Src[15];
    v23[v12 + 16] = Src[16];
    v23[v12 + 17] = Src[17];
    v23[v12 + 18] = Src[18];
    v23[v12 + 19] = Src[19];
    v23[v12 + 20] = Src[20];
    v23[v12 + 21] = Src[21];
    v23[v12 + 22] = Src[22];
    v23[v12 + 23] = Src[23];
    v23[v12 + 24] = Src[24];
    v23[v12 + 25] = Src[25];
    v23[v12 + 26] = Src[26];
    v23[v12 + 27] = Src[27];
    v23[v12 + 28] = Src[28];
    v23[v12 + 29] = Src[29];
    v23[v12 + 30] = Src[30];
    v23[v12 + 31] = Src[31];
    goto LABEL_18;
  }
  if ( v13 )
    memcpy(&v23[v12], Src, v13);
  sub_140007FE0(v21, v23, v3, v4);
  v9 = &Src[v13];
  v11 = 32 - v13;
  if ( 32 - v13 >= 0x40 )
  {
    v14 = (unsigned __int64)v11 >> 6;
    do
    {
      sub_140007FE0(v21, v9, v3, v4);
      v9 += 64;
      v11 -= 64;
      --v14;
    }
    while ( v14 );
  }
  if ( v11 )
LABEL_17:
    memcpy(v23, v9, v11);
LABEL_18:
  v15 = Src;
  do
  {
    *v15++ = 0;
    --v2;
  }
  while ( v2 );
  sub_1400069A0(v21, 1970169159i64, v3, v4);
  sub_1400069A0(v21, 1818588270i64, v16, v17);
  sub_1400069A0(v21, 1231384169i64, v18, v19);
  return sub_140006AB0(v21, a1);
}


// --- Function: sub_1400069A0 ---
__int64 __fastcall sub_1400069A0(__int64 a1, unsigned int a2)
{
  __int64 v2; // r8
  char *p_Src; // rbx
  __int64 v4; // r9
  unsigned int v6; // er10
  int v7; // edx
  unsigned int v8; // edi
  unsigned int v10; // er11
  unsigned int v11; // edx
  unsigned int v12; // ebp
  __int64 result; // rax
  __int64 v14; // r8
  __int64 v15; // r9
  unsigned __int64 v16; // rbp
  __int64 v17; // rsi
  __int64 v18; // rcx
  char Src; // [rsp+38h] [rbp+10h] BYREF
  char v20; // [rsp+39h] [rbp+11h]
  char v21; // [rsp+3Ah] [rbp+12h]
  char v22; // [rsp+3Bh] [rbp+13h]

  v2 = a2;
  p_Src = &Src;
  Src = a2;
  v4 = a2 >> 8;
  v6 = HIWORD(a2);
  v7 = *(_DWORD *)(a1 + 32);
  v8 = 4;
  *(_QWORD *)(a1 + 32) += 4i64;
  v10 = HIBYTE(a2);
  v20 = v4;
  v21 = v6;
  v22 = v10;
  v11 = v7 & 0x3F;
  if ( !v11 )
    goto LABEL_10;
  v12 = 64 - v11;
  if ( 64 - v11 > 4 )
  {
    *(_BYTE *)(v11 + a1 + 40) = v2;
    *(_BYTE *)(v11 + 1 + a1 + 40) = v4;
    *(_BYTE *)(v11 + 2 + a1 + 40) = v6;
    result = v11 + 3;
    *(_BYTE *)(result + a1 + 40) = v10;
    return result;
  }
  if ( v12 )
    memcpy((void *)(a1 + v11 + 40i64), &Src, v12);
  result = sub_140007FE0(a1, a1 + 40, v2, v4);
  v8 = 4 - v12;
  p_Src = &Src + v12;
  if ( 4 - v12 >= 0x40 )
  {
    v16 = (unsigned __int64)v8 >> 6;
    do
    {
      result = sub_140007FE0(a1, p_Src, v14, v15);
      p_Src += 64;
      v8 -= 64;
      --v16;
    }
    while ( v16 );
  }
  if ( v8 )
  {
LABEL_10:
    v17 = a1 - (_QWORD)p_Src;
    v18 = v8;
    do
    {
      result = (unsigned __int8)*p_Src;
      (p_Src++)[v17 + 40] = result;
      --v18;
    }
    while ( v18 );
  }
  return result;
}


// --- Function: sub_140006AB0 ---
__int64 __fastcall sub_140006AB0(_BYTE *a1, __int64 a2)
{
  _BYTE *v3; // r15
  char *v4; // r8
  __int64 v5; // r9
  unsigned int v6; // edi
  char *v7; // rcx
  int v8; // eax
  char *v9; // rbx
  __int64 v10; // rdx
  unsigned int v11; // esi
  unsigned int v12; // er14
  unsigned int v13; // eax
  __int64 v14; // rsi
  unsigned __int64 v15; // r14
  char v16; // al
  char *v17; // r14
  int v18; // esi
  unsigned int v19; // ebx
  int v20; // eax
  unsigned int v21; // er12
  __int64 v22; // rdx
  __int64 v23; // r8
  __int64 v24; // r9
  unsigned __int64 v25; // rdi
  char *v26; // rax
  int v27; // eax
  int *v28; // rcx
  __int64 result; // rax
  bool v30; // zf
  int v31[8]; // [rsp+20h] [rbp-79h] BYREF
  __int64 v32; // [rsp+40h] [rbp-59h]
  char v33[72]; // [rsp+48h] [rbp-51h] BYREF
  char Src[32]; // [rsp+90h] [rbp-9h] BYREF

  v3 = a1;
  sub_140008670(a1, Src);
  v6 = 0;
  v31[0] = 1779033703;
  v32 = 0i64;
  v31[1] = -1150833019;
  v7 = v33;
  v31[2] = 1013904242;
  v8 = 64;
  v31[3] = -1521486534;
  v31[4] = 1359893119;
  v31[5] = -1694144372;
  v31[6] = 528734635;
  v31[7] = 1541459225;
  do
  {
    *v7++ = 0;
    --v8;
  }
  while ( v8 );
  v9 = v3 + 104;
  v10 = v32 & 0x3F;
  v11 = 64;
  v32 += 64i64;
  v12 = v10;
  if ( !(_DWORD)v10 )
  {
LABEL_9:
    v15 = (unsigned __int64)v11 >> 6;
    do
    {
      sub_140007FE0(v31, v9, v4, v5);
      v9 += 64;
      v11 -= 64;
      --v15;
    }
    while ( v15 );
LABEL_11:
    if ( v11 )
      memcpy(v33, v9, v11);
    goto LABEL_13;
  }
  v13 = 64 - v10;
  if ( (unsigned int)(64 - v10) <= 0x40 )
  {
    v14 = v13;
    if ( v13 )
      memcpy(&v33[(unsigned int)v10], v3 + 104, v13);
    sub_140007FE0(v31, v33, v4, v5);
    v9 += v14;
    v11 = v12;
    if ( v12 < 0x40 )
      goto LABEL_11;
    goto LABEL_9;
  }
  v33[v10] = *v9;
  v33[(unsigned int)(v10 + 1)] = v3[105];
  v33[(unsigned int)(v10 + 2)] = v3[106];
  v33[(unsigned int)(v10 + 3)] = v3[107];
  v33[(unsigned int)(v10 + 4)] = v3[108];
  v33[(unsigned int)(v10 + 5)] = v3[109];
  v33[(unsigned int)(v10 + 6)] = v3[110];
  v33[(unsigned int)(v10 + 7)] = v3[111];
  v33[(unsigned int)(v10 + 8)] = v3[112];
  v33[(unsigned int)(v10 + 9)] = v3[113];
  v33[(unsigned int)(v10 + 10)] = v3[114];
  v33[(unsigned int)(v10 + 11)] = v3[115];
  v33[(unsigned int)(v10 + 12)] = v3[116];
  v33[(unsigned int)(v10 + 13)] = v3[117];
  v33[(unsigned int)(v10 + 14)] = v3[118];
  v33[(unsigned int)(v10 + 15)] = v3[119];
  v33[(unsigned int)(v10 + 16)] = v3[120];
  v33[(unsigned int)(v10 + 17)] = v3[121];
  v33[(unsigned int)(v10 + 18)] = v3[122];
  v33[(unsigned int)(v10 + 19)] = v3[123];
  v33[(unsigned int)(v10 + 20)] = v3[124];
  v33[(unsigned int)(v10 + 21)] = v3[125];
  v33[(unsigned int)(v10 + 22)] = v3[126];
  v33[(unsigned int)(v10 + 23)] = v3[127];
  v33[(unsigned int)(v10 + 24)] = v3[128];
  v33[(unsigned int)(v10 + 25)] = v3[129];
  v33[(unsigned int)(v10 + 26)] = v3[130];
  v33[(unsigned int)(v10 + 27)] = v3[131];
  v33[(unsigned int)(v10 + 28)] = v3[132];
  v33[(unsigned int)(v10 + 29)] = v3[133];
  v33[(unsigned int)(v10 + 30)] = v3[134];
  v33[(unsigned int)(v10 + 31)] = v3[135];
  v33[(unsigned int)(v10 + 32)] = v3[136];
  v33[(unsigned int)(v10 + 33)] = v3[137];
  v33[(unsigned int)(v10 + 34)] = v3[138];
  v33[(unsigned int)(v10 + 35)] = v3[139];
  v33[(unsigned int)(v10 + 36)] = v3[140];
  v33[(unsigned int)(v10 + 37)] = v3[141];
  v33[(unsigned int)(v10 + 38)] = v3[142];
  v33[(unsigned int)(v10 + 39)] = v3[143];
  v33[(unsigned int)(v10 + 40)] = v3[144];
  v33[(unsigned int)(v10 + 41)] = v3[145];
  v33[(unsigned int)(v10 + 42)] = v3[146];
  v33[(unsigned int)(v10 + 43)] = v3[147];
  v33[(unsigned int)(v10 + 44)] = v3[148];
  v33[(unsigned int)(v10 + 45)] = v3[149];
  v33[(unsigned int)(v10 + 46)] = v3[150];
  v33[(unsigned int)(v10 + 47)] = v3[151];
  v33[(unsigned int)(v10 + 48)] = v3[152];
  v33[(unsigned int)(v10 + 49)] = v3[153];
  v33[(unsigned int)(v10 + 50)] = v3[154];
  v33[(unsigned int)(v10 + 51)] = v3[155];
  v33[(unsigned int)(v10 + 52)] = v3[156];
  v33[(unsigned int)(v10 + 53)] = v3[157];
  v33[(unsigned int)(v10 + 54)] = v3[158];
  v33[(unsigned int)(v10 + 55)] = v3[159];
  v33[(unsigned int)(v10 + 56)] = v3[160];
  v33[(unsigned int)(v10 + 57)] = v3[161];
  v33[(unsigned int)(v10 + 58)] = v3[162];
  v33[(unsigned int)(v10 + 59)] = v3[163];
  v33[(unsigned int)(v10 + 60)] = v3[164];
  v33[(unsigned int)(v10 + 61)] = v3[165];
  v33[(unsigned int)(v10 + 62)] = v3[166];
  v33[(unsigned int)(v10 + 63)] = v3[167];
LABEL_13:
  v16 = v32;
  v17 = Src;
  v18 = 32;
  v19 = 32;
  v32 += 32i64;
  v20 = v16 & 0x3F;
  if ( !v20 )
    goto LABEL_23;
  v21 = 64 - v20;
  if ( (unsigned int)(64 - v20) > 0x20 )
  {
    v33[v20] = Src[0];
    v33[v20 + 1] = Src[1];
    v33[v20 + 2] = Src[2];
    v33[v20 + 3] = Src[3];
    v33[v20 + 4] = Src[4];
    v33[v20 + 5] = Src[5];
    v33[v20 + 6] = Src[6];
    v33[v20 + 7] = Src[7];
    v33[v20 + 8] = Src[8];
    v33[v20 + 9] = Src[9];
    v33[v20 + 10] = Src[10];
    v33[v20 + 11] = Src[11];
    v33[v20 + 12] = Src[12];
    v33[v20 + 13] = Src[13];
    v33[v20 + 14] = Src[14];
    v33[v20 + 15] = Src[15];
    v33[v20 + 16] = Src[16];
    v33[v20 + 17] = Src[17];
    v33[v20 + 18] = Src[18];
    v33[v20 + 19] = Src[19];
    v33[v20 + 20] = Src[20];
    v33[v20 + 21] = Src[21];
    v33[v20 + 22] = Src[22];
    v33[v20 + 23] = Src[23];
    v33[v20 + 24] = Src[24];
    v33[v20 + 25] = Src[25];
    v33[v20 + 26] = Src[26];
    v33[v20 + 27] = Src[27];
    v33[v20 + 28] = Src[28];
    v33[v20 + 29] = Src[29];
    v33[v20 + 30] = Src[30];
    v33[v20 + 31] = Src[31];
    goto LABEL_24;
  }
  if ( v21 )
  {
    v4 = Src;
    do
    {
      v22 = v6 + v20;
      ++v6;
      v33[v22] = *v4++;
    }
    while ( v6 < v21 );
  }
  sub_140007FE0(v31, v33, v4, v5);
  v17 = &Src[v21];
  v19 = 32 - v21;
  if ( 32 - v21 >= 0x40 )
  {
    v25 = (unsigned __int64)v19 >> 6;
    do
    {
      sub_140007FE0(v31, v17, v23, v24);
      v17 += 64;
      v19 -= 64;
      --v25;
    }
    while ( v25 );
  }
  if ( v19 )
LABEL_23:
    memcpy(v33, v17, v19);
LABEL_24:
  sub_140008670(v31, a2);
  v26 = Src;
  do
  {
    *v26++ = 0;
    --v18;
  }
  while ( v18 );
  v27 = 104;
  v28 = v31;
  do
  {
    *(_BYTE *)v28 = 0;
    v28 = (int *)((char *)v28 + 1);
    --v27;
  }
  while ( v27 );
  LODWORD(result) = 168;
  do
  {
    *v3++ = 0;
    v30 = (_DWORD)result == 1;
    result = (unsigned int)(result - 1);
  }
  while ( !v30 );
  return result;
}


// --- Function: sub_140007110 ---
char *__fastcall sub_140007110(__int64 a1, const void *a2, int a3)
{
  __int64 v3; // rdi
  __int64 v5; // rax
  bool v6; // cf
  char *v7; // r9
  char *v8; // r10
  char *v9; // r11
  _BYTE *v10; // rax
  char *v11; // rdi
  char *v12; // rsi
  char *v13; // r14
  char *v14; // r15
  char *v15; // r12
  char *v16; // r13
  char *v17; // rcx
  char *v18; // rbx
  __int64 v19; // r8
  char v20; // cl
  char v21; // dl
  char v22; // cl
  char v23; // dl
  char v24; // cl
  char v25; // dl
  char v26; // cl
  char v27; // dl
  char v28; // cl
  char v29; // cl
  char v30; // cl
  char v31; // cl
  char v32; // cl
  char v33; // dl
  char v34; // dl
  char v35; // cl
  char v36; // cl
  char v37; // cl
  char v38; // cl
  char v39; // cl
  char v40; // cl
  char v41; // cl
  char v42; // cl
  char v43; // cl
  char v44; // cl
  char v45; // cl
  char v46; // cl
  char v47; // cl
  char v48; // cl
  char v49; // cl
  char v50; // cl
  char v51; // cl
  char v52; // cl
  char v53; // cl
  char v54; // dl
  int v55; // esi
  int v56; // eax
  _BYTE *v57; // rcx
  int v58; // edx
  char *p_Src; // rdi
  __int64 v60; // rdx
  unsigned int v61; // er14
  unsigned int v62; // er12
  unsigned int v63; // eax
  __int64 v64; // rax
  bool v65; // cf
  __int64 v66; // rdi
  unsigned __int64 v67; // r15
  __int64 v68; // rbx
  __int64 v69; // rcx
  char *v70; // rcx
  int v71; // eax
  char *result; // rax
  char *v73; // [rsp+20h] [rbp-E0h]
  char *v74; // [rsp+28h] [rbp-D8h]
  char *v75; // [rsp+30h] [rbp-D0h]
  char *v76; // [rsp+38h] [rbp-C8h]
  char *v77; // [rsp+40h] [rbp-C0h]
  char *v78; // [rsp+48h] [rbp-B8h]
  char *v79; // [rsp+50h] [rbp-B0h]
  char *v80; // [rsp+58h] [rbp-A8h]
  char *v81; // [rsp+60h] [rbp-A0h]
  char *v82; // [rsp+68h] [rbp-98h]
  char *v83; // [rsp+70h] [rbp-90h]
  char *v84; // [rsp+78h] [rbp-88h]
  char *v85; // [rsp+80h] [rbp-80h]
  char *v86; // [rsp+88h] [rbp-78h]
  char *v87; // [rsp+90h] [rbp-70h]
  char *v88; // [rsp+98h] [rbp-68h]
  char *v89; // [rsp+A0h] [rbp-60h]
  char *v90; // [rsp+A8h] [rbp-58h]
  char *v91; // [rsp+B0h] [rbp-50h]
  char *v92; // [rsp+B8h] [rbp-48h]
  char *v93; // [rsp+C0h] [rbp-40h]
  char *v94; // [rsp+C8h] [rbp-38h]
  char *v95; // [rsp+D0h] [rbp-30h]
  char *v96; // [rsp+D8h] [rbp-28h]
  char *v97; // [rsp+E0h] [rbp-20h]
  char *v98; // [rsp+E8h] [rbp-18h]
  char *v99; // [rsp+F0h] [rbp-10h]
  char *v100; // [rsp+F8h] [rbp-8h]
  char *v101; // [rsp+100h] [rbp+0h]
  char *v102; // [rsp+108h] [rbp+8h]
  char *v103; // [rsp+110h] [rbp+10h]
  char *v104; // [rsp+118h] [rbp+18h]
  char *v105; // [rsp+120h] [rbp+20h]
  char *v106; // [rsp+128h] [rbp+28h]
  char *v107; // [rsp+130h] [rbp+30h]
  char *v108; // [rsp+138h] [rbp+38h]
  char *v109; // [rsp+140h] [rbp+40h]
  char *v110; // [rsp+148h] [rbp+48h]
  char *v111; // [rsp+150h] [rbp+50h]
  char *v112; // [rsp+158h] [rbp+58h]
  char *v113; // [rsp+160h] [rbp+60h]
  char *v114; // [rsp+168h] [rbp+68h]
  char *v115; // [rsp+170h] [rbp+70h]
  char *v116; // [rsp+178h] [rbp+78h]
  char *v117; // [rsp+180h] [rbp+80h]
  char *v118; // [rsp+188h] [rbp+88h]
  char *v119; // [rsp+190h] [rbp+90h]
  char *v120; // [rsp+198h] [rbp+98h]
  char *v121; // [rsp+1A0h] [rbp+A0h]
  char *v122; // [rsp+1A8h] [rbp+A8h]
  char *v123; // [rsp+1B0h] [rbp+B0h]
  char *v124; // [rsp+1B8h] [rbp+B8h]
  char *v125; // [rsp+1C0h] [rbp+C0h]
  char *v126; // [rsp+1C8h] [rbp+C8h]
  char *v127; // [rsp+1D0h] [rbp+D0h]
  char Src; // [rsp+1E0h] [rbp+E0h] BYREF
  char v130; // [rsp+1E1h] [rbp+E1h] BYREF
  char v131; // [rsp+1E2h] [rbp+E2h] BYREF
  char v132; // [rsp+1E3h] [rbp+E3h] BYREF
  char v133; // [rsp+1E4h] [rbp+E4h] BYREF
  char v134; // [rsp+1E5h] [rbp+E5h] BYREF
  char v135; // [rsp+1E6h] [rbp+E6h] BYREF
  char v136; // [rsp+1E7h] [rbp+E7h] BYREF
  char v137; // [rsp+1E8h] [rbp+E8h] BYREF
  char v138; // [rsp+1E9h] [rbp+E9h] BYREF
  char v139; // [rsp+1EAh] [rbp+EAh] BYREF
  char v140; // [rsp+1EBh] [rbp+EBh] BYREF
  char v141; // [rsp+1ECh] [rbp+ECh] BYREF
  char v142; // [rsp+1EDh] [rbp+EDh] BYREF
  char v143; // [rsp+1EEh] [rbp+EEh] BYREF
  char v144; // [rsp+1EFh] [rbp+EFh] BYREF
  char v145; // [rsp+1F0h] [rbp+F0h] BYREF
  char v146; // [rsp+1F1h] [rbp+F1h] BYREF
  char v147; // [rsp+1F2h] [rbp+F2h] BYREF
  char v148; // [rsp+1F3h] [rbp+F3h] BYREF
  char v149; // [rsp+1F4h] [rbp+F4h] BYREF
  char v150; // [rsp+1F5h] [rbp+F5h] BYREF
  char v151; // [rsp+1F6h] [rbp+F6h] BYREF
  char v152; // [rsp+1F7h] [rbp+F7h] BYREF
  char v153; // [rsp+1F8h] [rbp+F8h] BYREF
  char v154; // [rsp+1F9h] [rbp+F9h] BYREF
  char v155; // [rsp+1FAh] [rbp+FAh] BYREF
  char v156; // [rsp+1FBh] [rbp+FBh] BYREF
  char v157; // [rsp+1FCh] [rbp+FCh] BYREF
  char v158; // [rsp+1FDh] [rbp+FDh] BYREF
  char v159; // [rsp+1FEh] [rbp+FEh] BYREF
  char v160[33]; // [rsp+1FFh] [rbp+FFh] BYREF
  char v161; // [rsp+220h] [rbp+120h] BYREF
  char v162; // [rsp+221h] [rbp+121h] BYREF
  char v163; // [rsp+222h] [rbp+122h] BYREF
  char v164; // [rsp+223h] [rbp+123h] BYREF
  char v165; // [rsp+224h] [rbp+124h] BYREF
  char v166; // [rsp+225h] [rbp+125h] BYREF
  char v167; // [rsp+226h] [rbp+126h] BYREF
  char v168; // [rsp+227h] [rbp+127h] BYREF
  char v169; // [rsp+228h] [rbp+128h] BYREF
  char v170; // [rsp+229h] [rbp+129h] BYREF
  char v171; // [rsp+22Ah] [rbp+12Ah] BYREF
  char v172; // [rsp+22Bh] [rbp+12Bh] BYREF
  char v173; // [rsp+22Ch] [rbp+12Ch] BYREF
  char v174; // [rsp+22Dh] [rbp+12Dh] BYREF
  char v175; // [rsp+22Eh] [rbp+12Eh] BYREF
  char v176; // [rsp+22Fh] [rbp+12Fh] BYREF
  char v177; // [rsp+230h] [rbp+130h] BYREF
  char v178; // [rsp+231h] [rbp+131h] BYREF
  char v179; // [rsp+232h] [rbp+132h] BYREF
  char v180; // [rsp+233h] [rbp+133h] BYREF
  char v181; // [rsp+234h] [rbp+134h] BYREF
  char v182; // [rsp+235h] [rbp+135h] BYREF
  char v183; // [rsp+236h] [rbp+136h] BYREF
  char v184; // [rsp+237h] [rbp+137h] BYREF
  char v185; // [rsp+238h] [rbp+138h] BYREF
  char v186; // [rsp+239h] [rbp+139h] BYREF
  char v187; // [rsp+23Ah] [rbp+13Ah] BYREF
  char v188; // [rsp+23Bh] [rbp+13Bh] BYREF
  char v189; // [rsp+23Ch] [rbp+13Ch] BYREF
  char v190; // [rsp+23Dh] [rbp+13Dh] BYREF
  char v192[33]; // [rsp+23Fh] [rbp+13Fh] BYREF

  v3 = a3;
  if ( (unsigned int)a3 > 0x40 )
  {
    sub_140007F00(a2, (unsigned int)a3, &v161);
    v5 = 32i64;
    v6 = 1;
    while ( v6 )
    {
      *(&v161 + v5++) = 0;
      v6 = (unsigned __int64)v5 < 0x40;
      if ( v5 >= 64 )
        goto LABEL_5;
    }
    goto LABEL_32;
  }
  if ( a3 > 0 )
    memcpy(&v161, a2, (unsigned int)a3);
  v64 = v3;
  if ( v3 < 64 )
  {
    v65 = (unsigned __int64)v3 < 0x40;
    while ( v65 )
    {
      *(&v161 + v64++) = 0;
      v65 = (unsigned __int64)v64 < 0x40;
      if ( v64 >= 64 )
        goto LABEL_5;
    }
LABEL_32:
    _report_rangecheckfailure(a1);
    JUMPOUT(0x140007EF3i64);
  }
LABEL_5:
  v73 = &v133 - a1 - 105;
  v74 = &v166 - a1 - 105;
  v7 = &v161 - a1;
  v75 = &v134 - a1 - 105;
  v8 = &Src - a1;
  v76 = &v167 - a1 - 105;
  v9 = &v162 - a1;
  v10 = (_BYTE *)(a1 + 105);
  v11 = &v130 - a1;
  v77 = &v135 - a1 - 105;
  v12 = &v163 - a1;
  v13 = &v131 - a1;
  v14 = &v164 - a1;
  v15 = &v132 - a1;
  v78 = &v168 - a1 - 105;
  v16 = &v165 - a1;
  v79 = &v136 - a1 - 105;
  v80 = &v169 - a1 - 105;
  v81 = &v137 - a1 - 105;
  v82 = &v170 - a1 - 105;
  v83 = &v138 - a1 - 105;
  v84 = &v171 - a1 - 105;
  v85 = &v139 - a1 - 105;
  v86 = &v172 - a1 - 105;
  v87 = &v140 - a1 - 105;
  v88 = &v173 - a1 - 105;
  v89 = &v141 - a1 - 105;
  v90 = &v174 - a1 - 105;
  v91 = &v142 - a1 - 105;
  v92 = &v175 - a1 - 105;
  v93 = &v143 - a1 - 105;
  v94 = &v176 - a1 - 105;
  v95 = &v144 - a1 - 105;
  v96 = &v177 - a1 - 105;
  v97 = &v145 - a1 - 105;
  v98 = &v178 - a1 - 105;
  v99 = &v146 - a1 - 105;
  v100 = &v179 - a1 - 105;
  v101 = &v147 - a1 - 105;
  v102 = &v180 - a1 - 105;
  v103 = &v148 - a1 - 105;
  v104 = &v181 - a1 - 105;
  v105 = &v149 - a1 - 105;
  v106 = &v182 - a1 - 105;
  v107 = &v150 - a1 - 105;
  v108 = &v183 - a1 - 105;
  v109 = &v151 - a1 - 105;
  v110 = &v184 - a1 - 105;
  v111 = &v152 - a1 - 105;
  v112 = &v185 - a1 - 105;
  v113 = &v153 - a1 - 105;
  v114 = &v186 - a1 - 105;
  v115 = &v154 - a1 - 105;
  v116 = &v187 - a1 - 105;
  v117 = &v155 - a1 - 105;
  v118 = &v188 - a1 - 105;
  v119 = &v156 - a1 - 105;
  v120 = &v189 - a1 - 105;
  v121 = &v157 - a1 - 105;
  v122 = &v190 - a1 - 105;
  v123 = &v158 - a1 - 105;
  v124 = &v192[-a1 - 106];
  v125 = &v160[-a1 - 106];
  v126 = &v192[-a1 - 105];
  v17 = &v160[-a1 - 105];
  v18 = v73;
  v19 = 2i64;
  v127 = v17;
  do
  {
    v20 = v10[(_QWORD)v7 - 105];
    *(v10 - 1) = v20 ^ 0x5C;
    v21 = v9[(_QWORD)v10 - 105];
    v8[(_QWORD)v10 - 105] = v20 ^ 0x36;
    v22 = v21 ^ 0x36;
    *v10 = v21 ^ 0x5C;
    v23 = v12[(_QWORD)v10 - 105];
    v11[(_QWORD)v10 - 105] = v22;
    v24 = v23 ^ 0x36;
    v10[1] = v23 ^ 0x5C;
    v25 = v14[(_QWORD)v10 - 105];
    v13[(_QWORD)v10 - 105] = v24;
    v26 = v25 ^ 0x36;
    v10[2] = v25 ^ 0x5C;
    v27 = v16[(_QWORD)v10 - 105];
    v15[(_QWORD)v10 - 105] = v26;
    v18[(_QWORD)v10] = v27 ^ 0x36;
    v10[3] = v27 ^ 0x5C;
    v28 = v74[(_QWORD)v10];
    v10[4] = v28 ^ 0x5C;
    v75[(_QWORD)v10] = v28 ^ 0x36;
    v29 = v76[(_QWORD)v10];
    v10[5] = v29 ^ 0x5C;
    v77[(_QWORD)v10] = v29 ^ 0x36;
    v30 = v78[(_QWORD)v10];
    v10[6] = v30 ^ 0x5C;
    v79[(_QWORD)v10] = v30 ^ 0x36;
    v31 = v80[(_QWORD)v10];
    v10[7] = v31 ^ 0x5C;
    v81[(_QWORD)v10] = v31 ^ 0x36;
    v32 = v82[(_QWORD)v10];
    v10[8] = v32 ^ 0x5C;
    v83[(_QWORD)v10] = v32 ^ 0x36;
    v33 = v84[(_QWORD)v10];
    v85[(_QWORD)v10] = v33 ^ 0x36;
    v10[9] = v33 ^ 0x5C;
    v34 = v86[(_QWORD)v10];
    v10[10] = v34 ^ 0x5C;
    v87[(_QWORD)v10] = v34 ^ 0x36;
    v35 = v88[(_QWORD)v10];
    v10[11] = v35 ^ 0x5C;
    v89[(_QWORD)v10] = v35 ^ 0x36;
    v36 = v90[(_QWORD)v10];
    v10[12] = v36 ^ 0x5C;
    v91[(_QWORD)v10] = v36 ^ 0x36;
    v37 = v92[(_QWORD)v10];
    v10[13] = v37 ^ 0x5C;
    v93[(_QWORD)v10] = v37 ^ 0x36;
    v38 = v94[(_QWORD)v10];
    v10[14] = v38 ^ 0x5C;
    v95[(_QWORD)v10] = v38 ^ 0x36;
    v39 = v96[(_QWORD)v10];
    v10[15] = v39 ^ 0x5C;
    v97[(_QWORD)v10] = v39 ^ 0x36;
    v40 = v98[(_QWORD)v10];
    v10[16] = v40 ^ 0x5C;
    v99[(_QWORD)v10] = v40 ^ 0x36;
    v41 = v100[(_QWORD)v10];
    v10[17] = v41 ^ 0x5C;
    v101[(_QWORD)v10] = v41 ^ 0x36;
    v42 = v102[(_QWORD)v10];
    v10[18] = v42 ^ 0x5C;
    v103[(_QWORD)v10] = v42 ^ 0x36;
    v43 = v104[(_QWORD)v10];
    v10[19] = v43 ^ 0x5C;
    v105[(_QWORD)v10] = v43 ^ 0x36;
    v44 = v106[(_QWORD)v10] ^ 0x36;
    v10[20] = v106[(_QWORD)v10] ^ 0x5C;
    v107[(_QWORD)v10] = v44;
    v45 = v108[(_QWORD)v10];
    v10[21] = v45 ^ 0x5C;
    v109[(_QWORD)v10] = v45 ^ 0x36;
    v46 = v110[(_QWORD)v10];
    v10[22] = v46 ^ 0x5C;
    v111[(_QWORD)v10] = v46 ^ 0x36;
    v47 = v112[(_QWORD)v10];
    v10[23] = v47 ^ 0x5C;
    v113[(_QWORD)v10] = v47 ^ 0x36;
    v48 = v114[(_QWORD)v10];
    v10[24] = v48 ^ 0x5C;
    v115[(_QWORD)v10] = v48 ^ 0x36;
    v49 = v116[(_QWORD)v10];
    v10[25] = v49 ^ 0x5C;
    v117[(_QWORD)v10] = v49 ^ 0x36;
    v50 = v10[(_QWORD)v118];
    v10[26] = v50 ^ 0x5C;
    v10[(_QWORD)v119] = v50 ^ 0x36;
    v51 = v10[(_QWORD)v120];
    v10[27] = v51 ^ 0x5C;
    v10[(_QWORD)v121] = v51 ^ 0x36;
    v52 = v10[(_QWORD)v122];
    v10[28] = v52 ^ 0x5C;
    v10[(_QWORD)v123] = v52 ^ 0x36;
    v53 = v10[(_QWORD)v124];
    v10[29] = v53 ^ 0x5C;
    v10[(_QWORD)v125] = v53 ^ 0x36;
    v54 = v10[(_QWORD)v126];
    v10[(_QWORD)v127] = v54 ^ 0x36;
    v18 = v73;
    v10[30] = v54 ^ 0x5C;
    v10 += 32;
    --v19;
  }
  while ( v19 );
  v55 = 64;
  v56 = 64;
  *(_DWORD *)a1 = 1779033703;
  v57 = (_BYTE *)(a1 + 40);
  *(_DWORD *)(a1 + 4) = -1150833019;
  *(_DWORD *)(a1 + 8) = 1013904242;
  *(_DWORD *)(a1 + 12) = -1521486534;
  *(_DWORD *)(a1 + 16) = 1359893119;
  *(_DWORD *)(a1 + 20) = -1694144372;
  *(_DWORD *)(a1 + 24) = 528734635;
  *(_DWORD *)(a1 + 28) = 1541459225;
  *(_QWORD *)(a1 + 32) = 0i64;
  do
  {
    *v57++ = 0;
    --v56;
  }
  while ( v56 );
  v58 = *(_DWORD *)(a1 + 32);
  p_Src = &Src;
  *(_QWORD *)(a1 + 32) += 64i64;
  v60 = v58 & 0x3F;
  v61 = 64;
  v62 = v60;
  if ( !(_DWORD)v60 )
    goto LABEL_22;
  v63 = 64 - v60;
  if ( (unsigned int)(64 - v60) > 0x40 )
  {
    *(_BYTE *)(v60 + a1 + 40) = Src;
    *(_BYTE *)((unsigned int)(v60 + 1) + a1 + 40) = v130;
    *(_BYTE *)((unsigned int)(v60 + 2) + a1 + 40) = v131;
    *(_BYTE *)((unsigned int)(v60 + 3) + a1 + 40) = v132;
    *(_BYTE *)((unsigned int)(v60 + 4) + a1 + 40) = v133;
    *(_BYTE *)((unsigned int)(v60 + 5) + a1 + 40) = v134;
    *(_BYTE *)((unsigned int)(v60 + 6) + a1 + 40) = v135;
    *(_BYTE *)((unsigned int)(v60 + 7) + a1 + 40) = v136;
    *(_BYTE *)((unsigned int)(v60 + 8) + a1 + 40) = v137;
    *(_BYTE *)((unsigned int)(v60 + 9) + a1 + 40) = v138;
    *(_BYTE *)((unsigned int)(v60 + 10) + a1 + 40) = v139;
    *(_BYTE *)((unsigned int)(v60 + 11) + a1 + 40) = v140;
    *(_BYTE *)((unsigned int)(v60 + 12) + a1 + 40) = v141;
    *(_BYTE *)((unsigned int)(v60 + 13) + a1 + 40) = v142;
    *(_BYTE *)((unsigned int)(v60 + 14) + a1 + 40) = v143;
    *(_BYTE *)((unsigned int)(v60 + 15) + a1 + 40) = v144;
    *(_BYTE *)((unsigned int)(v60 + 16) + a1 + 40) = v145;
    *(_BYTE *)((unsigned int)(v60 + 17) + a1 + 40) = v146;
    *(_BYTE *)((unsigned int)(v60 + 18) + a1 + 40) = v147;
    *(_BYTE *)((unsigned int)(v60 + 19) + a1 + 40) = v148;
    *(_BYTE *)((unsigned int)(v60 + 20) + a1 + 40) = v149;
    *(_BYTE *)((unsigned int)(v60 + 21) + a1 + 40) = v150;
    *(_BYTE *)((unsigned int)(v60 + 22) + a1 + 40) = v151;
    *(_BYTE *)((unsigned int)(v60 + 23) + a1 + 40) = v152;
    *(_BYTE *)((unsigned int)(v60 + 24) + a1 + 40) = v153;
    *(_BYTE *)((unsigned int)(v60 + 25) + a1 + 40) = v154;
    *(_BYTE *)((unsigned int)(v60 + 26) + a1 + 40) = v155;
    *(_BYTE *)((unsigned int)(v60 + 27) + a1 + 40) = v156;
    *(_BYTE *)((unsigned int)(v60 + 28) + a1 + 40) = v157;
    *(_BYTE *)((unsigned int)(v60 + 29) + a1 + 40) = v158;
    *(_BYTE *)((unsigned int)(v60 + 30) + a1 + 40) = v159;
    *(_BYTE *)((unsigned int)(v60 + 31) + a1 + 40) = v160[0];
    *(_BYTE *)((unsigned int)(v60 + 32) + a1 + 40) = v160[1];
    *(_BYTE *)((unsigned int)(v60 + 33) + a1 + 40) = v160[2];
    *(_BYTE *)((unsigned int)(v60 + 34) + a1 + 40) = v160[3];
    *(_BYTE *)((unsigned int)(v60 + 35) + a1 + 40) = v160[4];
    *(_BYTE *)((unsigned int)(v60 + 36) + a1 + 40) = v160[5];
    *(_BYTE *)((unsigned int)(v60 + 37) + a1 + 40) = v160[6];
    *(_BYTE *)((unsigned int)(v60 + 38) + a1 + 40) = v160[7];
    *(_BYTE *)((unsigned int)(v60 + 39) + a1 + 40) = v160[8];
    *(_BYTE *)((unsigned int)(v60 + 40) + a1 + 40) = v160[9];
    *(_BYTE *)((unsigned int)(v60 + 41) + a1 + 40) = v160[10];
    *(_BYTE *)((unsigned int)(v60 + 42) + a1 + 40) = v160[11];
    *(_BYTE *)((unsigned int)(v60 + 43) + a1 + 40) = v160[12];
    *(_BYTE *)((unsigned int)(v60 + 44) + a1 + 40) = v160[13];
    *(_BYTE *)((unsigned int)(v60 + 45) + a1 + 40) = v160[14];
    *(_BYTE *)((unsigned int)(v60 + 46) + a1 + 40) = v160[15];
    *(_BYTE *)((unsigned int)(v60 + 47) + a1 + 40) = v160[16];
    *(_BYTE *)((unsigned int)(v60 + 48) + a1 + 40) = v160[17];
    *(_BYTE *)((unsigned int)(v60 + 49) + a1 + 40) = v160[18];
    *(_BYTE *)((unsigned int)(v60 + 50) + a1 + 40) = v160[19];
    *(_BYTE *)((unsigned int)(v60 + 51) + a1 + 40) = v160[20];
    *(_BYTE *)((unsigned int)(v60 + 52) + a1 + 40) = v160[21];
    *(_BYTE *)((unsigned int)(v60 + 53) + a1 + 40) = v160[22];
    *(_BYTE *)((unsigned int)(v60 + 54) + a1 + 40) = v160[23];
    *(_BYTE *)((unsigned int)(v60 + 55) + a1 + 40) = v160[24];
    *(_BYTE *)((unsigned int)(v60 + 56) + a1 + 40) = v160[25];
    *(_BYTE *)((unsigned int)(v60 + 57) + a1 + 40) = v160[26];
    *(_BYTE *)((unsigned int)(v60 + 58) + a1 + 40) = v160[27];
    *(_BYTE *)((unsigned int)(v60 + 59) + a1 + 40) = v160[28];
    *(_BYTE *)((unsigned int)(v60 + 60) + a1 + 40) = v160[29];
    *(_BYTE *)((unsigned int)(v60 + 61) + a1 + 40) = v160[30];
    *(_BYTE *)((unsigned int)(v60 + 62) + a1 + 40) = v160[31];
    *(_BYTE *)((unsigned int)(v60 + 63) + a1 + 40) = v160[32];
    goto LABEL_27;
  }
  v66 = v63;
  if ( v63 )
    memcpy((void *)(a1 + (unsigned int)v60 + 40i64), &Src, v63);
  sub_140007FE0(a1, a1 + 40, v19, v7);
  p_Src = &Src + v66;
  v61 = v62;
  if ( v62 >= 0x40 )
  {
LABEL_22:
    v67 = (unsigned __int64)v61 >> 6;
    do
    {
      sub_140007FE0(a1, p_Src, v19, v7);
      p_Src += 64;
      v61 -= 64;
      --v67;
    }
    while ( v67 );
  }
  if ( v61 )
  {
    v68 = a1 - (_QWORD)p_Src;
    v69 = v61;
    do
    {
      p_Src[v68 + 40] = *p_Src;
      ++p_Src;
      --v69;
    }
    while ( v69 );
  }
LABEL_27:
  v70 = &v161;
  v71 = 64;
  do
  {
    *v70++ = 0;
    --v71;
  }
  while ( v71 );
  result = &Src;
  do
  {
    *result++ = 0;
    --v55;
  }
  while ( v55 );
  return result;
}


// --- Function: sub_140007F00 ---
int *__fastcall sub_140007F00(__int64 a1, unsigned int a2, __int64 a3)
{
  __int64 v4; // r8
  char *v6; // rcx
  int v7; // eax
  int v8; // ecx
  int *result; // rax
  int v10[8]; // [rsp+20h] [rbp-88h] BYREF
  __int64 v11; // [rsp+40h] [rbp-68h]
  char v12; // [rsp+48h] [rbp-60h] BYREF

  v10[0] = 1779033703;
  v4 = a2;
  v10[1] = -1150833019;
  v10[2] = 1013904242;
  v6 = &v12;
  v10[3] = -1521486534;
  v10[4] = 1359893119;
  v7 = 64;
  v10[5] = -1694144372;
  v10[6] = 528734635;
  v10[7] = 1541459225;
  v11 = 0i64;
  do
  {
    *v6++ = 0;
    --v7;
  }
  while ( v7 );
  sub_140008860(v10, a1, v4);
  sub_140008670(v10, a3);
  v8 = 104;
  result = v10;
  do
  {
    *(_BYTE *)result = 0;
    result = (int *)((char *)result + 1);
    --v8;
  }
  while ( v8 );
  return result;
}


// --- Function: sub_140007FE0 ---
__int64 __fastcall sub_140007FE0(int *a1, unsigned __int8 *a2)
{
  int v3; // ecx
  int v4; // eax
  int v5; // ecx
  int v6; // eax
  int v7; // ecx
  int v8; // eax
  int v9; // ecx
  int v10; // eax
  int v11; // ecx
  int v12; // eax
  int v13; // ecx
  int v14; // eax
  int v15; // ebp
  int v16; // ecx
  int v17; // eax
  int v18; // ecx
  int v19; // eax
  int v20; // ecx
  int v21; // eax
  int v22; // ecx
  int v23; // eax
  int v24; // ecx
  int v25; // eax
  int v26; // ecx
  int v27; // eax
  int v28; // ebp
  __int64 v29; // r12
  unsigned int v30; // ebp
  int v31; // ecx
  int *v32; // rax
  unsigned int v33; // er9
  unsigned int v34; // er10
  unsigned int v35; // esi
  unsigned int v36; // er11
  unsigned int v37; // edi
  unsigned int v38; // er14
  unsigned int v39; // er9
  unsigned int v40; // er10
  int v41; // ebx
  unsigned int v42; // er9
  unsigned int v43; // ebx
  unsigned int v44; // er11
  unsigned int v45; // er10
  int v46; // edx
  unsigned int v47; // ebx
  unsigned int v48; // er11
  int v49; // edx
  int v50; // ebx
  int v51; // er11
  unsigned int v52; // er10
  int v53; // er9
  int v54; // er14
  int v55; // ebp
  int v56; // esi
  int v57; // edi
  int v58; // er8
  int v59; // eax
  int v60; // ecx
  int v61; // er8
  int v62; // eax
  int v63; // ecx
  int v64; // er8
  int v65; // eax
  int v66; // ecx
  int v67; // er8
  __int64 result; // rax
  int v69; // [rsp+0h] [rbp-138h]
  int v70; // [rsp+4h] [rbp-134h]
  int v71; // [rsp+8h] [rbp-130h]
  int v72[11]; // [rsp+Ch] [rbp-12Ch]
  int v73[50]; // [rsp+38h] [rbp-100h] BYREF

  v3 = a2[5] | (a2[4] << 8);
  v69 = a2[3] | ((a2[2] | ((a2[1] | (*a2 << 8)) << 8)) << 8);
  v4 = a2[9];
  v70 = a2[7] | ((a2[6] | (v3 << 8)) << 8);
  v5 = a2[11] | ((a2[10] | ((v4 | (a2[8] << 8)) << 8)) << 8);
  v6 = a2[13];
  v71 = v5;
  v7 = a2[15] | ((a2[14] | ((v6 | (a2[12] << 8)) << 8)) << 8);
  v8 = a2[17];
  v72[0] = v7;
  v9 = a2[19] | ((a2[18] | ((v8 | (a2[16] << 8)) << 8)) << 8);
  v10 = a2[21];
  v72[1] = v9;
  v11 = a2[23] | ((a2[22] | ((v10 | (a2[20] << 8)) << 8)) << 8);
  v12 = a2[25];
  v72[2] = v11;
  v13 = a2[27] | ((a2[26] | ((v12 | (a2[24] << 8)) << 8)) << 8);
  v14 = a2[29];
  v72[3] = v13;
  v15 = a2[56] << 8;
  v16 = a2[31] | ((a2[30] | ((v14 | (a2[28] << 8)) << 8)) << 8);
  v17 = a2[33];
  v72[4] = v16;
  v18 = a2[35] | ((a2[34] | ((v17 | (a2[32] << 8)) << 8)) << 8);
  v19 = a2[37];
  v72[5] = v18;
  v20 = a2[39] | ((a2[38] | ((v19 | (a2[36] << 8)) << 8)) << 8);
  v21 = a2[41];
  v72[6] = v20;
  v22 = a2[43] | ((a2[42] | ((v21 | (a2[40] << 8)) << 8)) << 8);
  v23 = a2[45];
  v72[7] = v22;
  v24 = a2[47] | ((a2[46] | ((v23 | (a2[44] << 8)) << 8)) << 8);
  v25 = a2[49];
  v72[8] = v24;
  v26 = a2[51] | ((a2[50] | ((v25 | (a2[48] << 8)) << 8)) << 8);
  v27 = a2[53];
  v72[9] = v26;
  v28 = a2[57] | v15;
  v72[10] = a2[55] | ((a2[54] | ((v27 | (a2[52] << 8)) << 8)) << 8);
  v29 = 6i64;
  v30 = a2[59] | ((a2[58] | (v28 << 8)) << 8);
  v31 = a2[61] | (a2[60] << 8);
  v73[0] = v30;
  v32 = v73;
  v73[1] = a2[63] | ((a2[62] | (v31 << 8)) << 8);
  do
  {
    v33 = *(v32 - 13);
    v34 = *(v32 - 12);
    v35 = v32[1];
    v36 = *(v32 - 11);
    v37 = *(v32 - 10);
    v38 = *(v32 - 5)
        + *(v32 - 14)
        + ((v30 >> 10) ^ __ROR4__(v30, 17) ^ __ROR4__(v30, 19))
        + ((v33 >> 3) ^ __ROR4__(v33, 7) ^ __ROR4__(v33, 18));
    v32[2] = v38;
    v39 = *(v32 - 4)
        + ((v34 >> 3) ^ __ROR4__(v34, 7) ^ __ROR4__(v34, 18))
        + ((v35 >> 10) ^ __ROR4__(v35, 17) ^ __ROR4__(v35, 19))
        + v33;
    v32[3] = v39;
    v40 = *(v32 - 3)
        + ((v36 >> 3) ^ __ROR4__(v36, 7) ^ __ROR4__(v36, 18))
        + ((v38 >> 10) ^ __ROR4__(v38, 17) ^ __ROR4__(v38, 19))
        + v34;
    v32[4] = v40;
    v41 = ((v37 >> 3) ^ __ROR4__(v37, 7) ^ __ROR4__(v37, 18)) + ((v39 >> 10) ^ __ROR4__(v39, 17) ^ __ROR4__(v39, 19));
    v42 = *(v32 - 8);
    v43 = v36 + *(v32 - 2) + v41;
    v44 = *(v32 - 9);
    v32[5] = v43;
    v45 = v37
        + *(v32 - 1)
        + ((v44 >> 3) ^ __ROR4__(v44, 7) ^ __ROR4__(v44, 18))
        + (__ROR4__(v40, 17) ^ __ROR4__(v40, 19) ^ (v40 >> 10));
    v32[6] = v45;
    v46 = (v43 >> 10) ^ __ROR4__(v43, 17) ^ __ROR4__(v43, 19);
    v47 = *(v32 - 7);
    v48 = v30 + v46 + ((v42 >> 3) ^ __ROR4__(v42, 7) ^ __ROR4__(v42, 18)) + v44;
    v32[7] = v48;
    v49 = ((unsigned int)*(v32 - 6) >> 3) ^ __ROR4__(*(v32 - 6), 7) ^ __ROR4__(*(v32 - 6), 18);
    v30 = v35
        + v42
        + ((v47 >> 3) ^ __ROR4__(v47, 7) ^ __ROR4__(v47, 18))
        + ((v45 >> 10) ^ __ROR4__(v45, 17) ^ __ROR4__(v45, 19));
    v32[8] = v30;
    v32[9] = v47 + v38 + ((v48 >> 10) ^ __ROR4__(v48, 17) ^ __ROR4__(v48, 19)) + v49;
    v32 += 8;
    --v29;
  }
  while ( v29 );
  v50 = *a1;
  v51 = a1[1];
  v52 = a1[2];
  v53 = a1[3];
  v54 = a1[4];
  v55 = a1[5];
  v56 = a1[6];
  v57 = a1[7];
  do
  {
    v58 = v57
        + *(int *)((char *)&v69 + v29)
        + *(_DWORD *)((char *)&unk_140011070 + v29)
        + (v54 & v55 ^ v56 & ~v54)
        + (__ROR4__(v54, 6) ^ __ROR4__(v54, 11) ^ __ROR4__(v54, 25));
    v57 = v58 + v53;
    v59 = __ROR4__(v58 + v53, 11);
    v60 = v55 & ~(v58 + v53);
    v53 = (v50 & v51 ^ v52 & (v50 ^ v51)) + (__ROR4__(v50, 2) ^ __ROR4__(v50, 13) ^ __ROR4__(v50, 22)) + v58;
    v61 = v56
        + *(int *)((char *)&v70 + v29)
        + *(_DWORD *)((char *)&unk_140011070 + v29 + 4)
        + (v57 & v54 ^ v60)
        + (__ROR4__(v57, 6) ^ v59 ^ __ROR4__(v57, 25));
    v56 = v61 + v52;
    v62 = __ROR4__(v61 + v52, 11);
    v63 = ~(v61 + v52);
    v52 = (v53 & v50 ^ v51 & (v53 ^ v50)) + (__ROR4__(v53, 2) ^ __ROR4__(v53, 13) ^ __ROR4__(v53, 22)) + v61;
    v64 = v55
        + *(int *)((char *)&v72[-1] + v29)
        + *(_DWORD *)((char *)&unk_140011070 + v29 + 8)
        + (v56 & v57 ^ v54 & v63)
        + (__ROR4__(v56, 6) ^ v62 ^ __ROR4__(v56, 25));
    v55 = v64 + v51;
    v65 = __ROR4__(v64 + v51, 11);
    v66 = v57 & ~(v64 + v51);
    v51 = (v52 & v53 ^ v50 & (v52 ^ v53)) + (__ROR4__(v52, 2) ^ __ROR4__(v52, 13) ^ __ROR4__(v52, 22)) + v64;
    v67 = v54
        + *(int *)((char *)v72 + v29)
        + *(_DWORD *)((char *)&unk_140011070 + v29 + 12)
        + (v55 & v56 ^ v66)
        + (__ROR4__(v55, 6) ^ v65 ^ __ROR4__(v55, 25));
    result = v51 & v52;
    v54 = v67 + v50;
    v29 += 16i64;
    v50 = (result ^ v53 & (v51 ^ v52)) + (__ROR4__(v51, 2) ^ __ROR4__(v51, 13) ^ __ROR4__(v51, 22)) + v67;
  }
  while ( v29 < 256 );
  *a1 += v50;
  a1[1] += v51;
  a1[2] += v52;
  a1[3] += v53;
  a1[4] += v54;
  a1[5] += v55;
  a1[6] += v56;
  a1[7] += v57;
  return result;
}


// --- Function: sub_140008670 ---
__int64 __fastcall sub_140008670(__int64 a1, _BYTE *a2)
{
  __int64 v4; // rsi
  __int64 v5; // r8
  unsigned int v6; // er8
  __int64 result; // rax

  v4 = 8i64 * *(_QWORD *)(a1 + 32);
  v5 = *(_QWORD *)(a1 + 32) & 0x3Fi64;
  *(_BYTE *)(v5 + a1 + 40) = 0x80;
  v6 = v5 + 1;
  if ( v6 > 0x38 )
  {
    if ( v6 < 0x40 )
      memset((void *)(a1 + v6 + 40i64), 0, 64 - v6);
    sub_140007FE0((int *)a1, (unsigned __int8 *)(a1 + 40));
    v6 = 0;
    goto LABEL_6;
  }
  if ( v6 < 0x38 )
LABEL_6:
    memset((void *)(a1 + v6 + 40i64), 0, 56 - v6);
  *(_BYTE *)(a1 + 96) = HIBYTE(v4);
  *(_BYTE *)(a1 + 97) = BYTE6(v4);
  *(_BYTE *)(a1 + 98) = BYTE5(v4);
  *(_BYTE *)(a1 + 99) = BYTE4(v4);
  *(_BYTE *)(a1 + 100) = BYTE3(v4);
  *(_BYTE *)(a1 + 101) = BYTE2(v4);
  *(_BYTE *)(a1 + 102) = BYTE1(v4);
  *(_BYTE *)(a1 + 103) = v4;
  sub_140007FE0((int *)a1, (unsigned __int8 *)(a1 + 40));
  *a2 = *(_BYTE *)(a1 + 3);
  a2[1] = *(_BYTE *)(a1 + 2);
  a2[2] = BYTE1(*(_DWORD *)a1);
  a2[3] = *(_BYTE *)a1;
  a2[4] = *(_BYTE *)(a1 + 7);
  a2[5] = *(_BYTE *)(a1 + 6);
  a2[6] = BYTE1(*(_DWORD *)(a1 + 4));
  a2[7] = *(_BYTE *)(a1 + 4);
  a2[8] = *(_BYTE *)(a1 + 11);
  a2[9] = *(_BYTE *)(a1 + 10);
  a2[10] = BYTE1(*(_DWORD *)(a1 + 8));
  a2[11] = *(_BYTE *)(a1 + 8);
  a2[12] = *(_BYTE *)(a1 + 15);
  a2[13] = *(_BYTE *)(a1 + 14);
  a2[14] = BYTE1(*(_DWORD *)(a1 + 12));
  a2[15] = *(_BYTE *)(a1 + 12);
  a2[16] = *(_BYTE *)(a1 + 19);
  a2[17] = *(_BYTE *)(a1 + 18);
  a2[18] = BYTE1(*(_DWORD *)(a1 + 16));
  a2[19] = *(_BYTE *)(a1 + 16);
  a2[20] = *(_BYTE *)(a1 + 23);
  a2[21] = *(_BYTE *)(a1 + 22);
  a2[22] = BYTE1(*(_DWORD *)(a1 + 20));
  a2[23] = *(_BYTE *)(a1 + 20);
  a2[24] = *(_BYTE *)(a1 + 27);
  a2[25] = *(_BYTE *)(a1 + 26);
  a2[26] = BYTE1(*(_DWORD *)(a1 + 24));
  a2[27] = *(_BYTE *)(a1 + 24);
  a2[28] = *(_BYTE *)(a1 + 31);
  a2[29] = *(_BYTE *)(a1 + 30);
  a2[30] = BYTE1(*(_DWORD *)(a1 + 28));
  result = *(unsigned __int8 *)(a1 + 28);
  a2[31] = result;
  return result;
}


// --- Function: sub_140008860 ---
__int64 __fastcall sub_140008860(__int64 a1, unsigned __int8 *a2, unsigned int a3)
{
  __int64 v3; // rdi
  int v5; // er8
  int v7; // er8
  unsigned int v8; // edx
  unsigned int v9; // ebp
  __int64 result; // rax
  __int64 v11; // rcx
  unsigned __int8 *v12; // r9
  __int64 v13; // rcx
  unsigned __int64 v14; // rbp
  __int64 v15; // rsi
  __int64 v16; // rcx

  if ( a3 )
  {
    v3 = a3;
    v5 = *(_DWORD *)(a1 + 32);
    *(_QWORD *)(a1 + 32) += v3;
    v7 = v5 & 0x3F;
    if ( v7 )
    {
      v8 = 0;
      v9 = 64 - v7;
      if ( (unsigned int)v3 < 64 - v7 )
      {
        do
        {
          result = *a2;
          v11 = v8 + v7;
          ++v8;
          *(_BYTE *)(v11 + a1 + 40) = result;
          ++a2;
        }
        while ( v8 < (unsigned int)v3 );
        return result;
      }
      if ( v9 )
      {
        v12 = a2;
        do
        {
          v13 = v8 + v7;
          ++v8;
          *(_BYTE *)(v13 + a1 + 40) = *v12++;
        }
        while ( v8 < v9 );
      }
      sub_140007FE0((int *)a1, (unsigned __int8 *)(a1 + 40));
      result = v9;
      a2 += v9;
      LODWORD(v3) = v3 - v9;
    }
    if ( (unsigned int)v3 >= 0x40 )
    {
      v14 = (unsigned __int64)(unsigned int)v3 >> 6;
      do
      {
        result = sub_140007FE0((int *)a1, a2);
        a2 += 64;
        LODWORD(v3) = v3 - 64;
        --v14;
      }
      while ( v14 );
    }
    if ( (_DWORD)v3 )
    {
      v15 = a1 - (_QWORD)a2;
      v16 = (unsigned int)v3;
      do
      {
        result = *a2;
        (a2++)[v15 + 40] = result;
        --v16;
      }
      while ( v16 );
    }
  }
  return result;
}


// --- Function: sub_140008960 ---
__int64 __fastcall sub_140008960(__int64 a1)
{
  int v1; // esi
  unsigned int v4; // edi
  int v5; // er11
  int v6; // er10
  char v7; // bp
  char v8; // al
  char v9; // r9
  char v10; // r8
  char v11; // dl
  unsigned int v12; // eax
  char *v13; // rax
  char v14[176]; // [rsp+30h] [rbp-158h] BYREF
  char v15[128]; // [rsp+E0h] [rbp-A8h] BYREF

  v1 = *(_DWORD *)(a1 + 1772);
  if ( *(_DWORD *)(a1 + 1504) != v1 )
    return 0i64;
  sub_1400091C0(
    (unsigned int)v15,
    v1,
    (unsigned int)&unk_140010E60,
    512,
    *(unsigned __int8 *)(a1 + 1777) | ((*(unsigned __int8 *)(a1 + 1778) | (*(unsigned __int16 *)(a1 + 1779) << 8)) << 8));
  v4 = 1;
  v5 = 0;
  v6 = 128;
  if ( v1 > 0 )
  {
    v7 = *(_BYTE *)(a1 + 1776);
    do
    {
      v8 = v7 ^ v15[v5] ^ (23 * v5 - 93);
      if ( (unsigned __int64)v5 >= 0x80 )
      {
        _report_rangecheckfailure(v5);
        JUMPOUT(0x140008B11i64);
      }
      v9 = *(_BYTE *)(v5 + a1 + 1376);
      v15[v5] = 0;
      v10 = v8 - 32;
      if ( (unsigned __int8)(v8 - 97) > 0x19u )
        v10 = v8;
      v11 = v9 - 32;
      if ( (unsigned __int8)(v9 - 97) > 0x19u )
        v11 = v9;
      v12 = 0;
      if ( v11 == v10 )
        v12 = v4;
      ++v5;
      v4 = v12;
    }
    while ( v5 < v1 );
  }
  v13 = v15;
  do
  {
    *v13++ = 0;
    --v6;
  }
  while ( v6 );
  if ( v4 )
  {
    sub_140007110((__int64)v14, (const void *)(a1 + 1777), 32);
    sub_140008860((__int64)v14, "secret-room", 0xBu);
    sub_140006AB0(v14, a1 + 1809);
    *(_DWORD *)(a1 + 1844) = 1;
  }
  return v4;
}


// --- Function: sub_140008B20 ---
__int64 __fastcall sub_140008B20(__int64 a1)
{
  int v2; // er9
  int v3; // ecx
  __int64 v4; // r8
  int v5; // edx
  int v6; // edx
  __int64 result; // rax

  v2 = 0;
  do
  {
    if ( v2 >= *(_DWORD *)(a1 + 1900) )
      break;
    v3 = v2;
    v4 = 28i64 * v2;
    *(_BYTE *)(v4 + a1 + 4) = v2;
    v5 = (unsigned __int64)(2454267027i64 * v2++) >> 32;
    v6 = ((unsigned int)v5 >> 31) + (v5 >> 2);
    *(float *)(v4 + a1 + 8) = (float)(49 * (v3 - 7 * v6) + 230);
    result = (unsigned int)(49 * v6 + 370);
    *(float *)(v4 + a1 + 12) = (float)(49 * v6 + 370);
    *(_DWORD *)(v4 + a1 + 16) = 1110966272;
    *(_QWORD *)(v4 + a1 + 20) = 1110966272i64;
    *(_DWORD *)(v4 + a1 + 28) = 0;
  }
  while ( v2 < 49 );
  return result;
}


// --- Function: sub_140008BB0 ---
__int64 __fastcall sub_140008BB0(
        __int64 a1,
        unsigned __int8 a2,
        unsigned int a3,
        unsigned int a4,
        unsigned int a5,
        unsigned int a6)
{
  unsigned int v6; // ebx
  unsigned int v8; // er12
  unsigned int v12; // esi
  unsigned int v13; // er14
  unsigned int v14; // ebx
  int *v15; // rbx
  __int128 v16; // xmm1
  __int64 v17; // rax
  __int128 v18; // xmm0
  __int128 v19; // xmm1
  __int128 v20; // xmm0
  int v22; // eax
  __int128 v23[3]; // [rsp+30h] [rbp-B8h] BYREF
  __int128 v24[3]; // [rsp+60h] [rbp-88h] BYREF
  int v25; // [rsp+F8h] [rbp+10h] BYREF
  unsigned int v26; // [rsp+100h] [rbp+18h]
  unsigned int v27; // [rsp+108h] [rbp+20h]

  v27 = a4;
  v26 = a3;
  v6 = a6;
  v8 = a5;
  v25 = -4144960;
  DrawRectangle(a3, a4, a5, a6, -4144960);
  a5 = -1;
  v12 = a3 + v8;
  DrawLine(a3, a4, a3 + v8 - 1, a4, -1);
  v13 = v6 + a4;
  a5 = -1;
  DrawLine(v26, a4, v26, v6 + a4 - 1, -1);
  a5 = -11513776;
  DrawLine(v12 - 1, a4, v12 - 1, v6 + a4 - 1, -11513776);
  v14 = v26;
  a5 = -11513776;
  DrawLine(v26, v13 - 1, v12 - 1, v13 - 1, -11513776);
  a5 = -2105377;
  v12 -= 2;
  DrawLine(v14 + 1, a4 + 1, v12, a4 + 1, -2105377);
  a5 = -2105377;
  DrawLine(v14 + 1, a4 + 1, v14 + 1, v13 - 2, -2105377);
  a5 = -8224126;
  DrawLine(v12, a4 + 1, v12, v13 - 2, -8224126);
  a5 = -8224126;
  DrawLine(v14 + 1, v13 - 2, v12, v13 - 2, -8224126);
  v15 = &v25;
  if ( a2 == 32 )
    v15 = (int *)"SP";
  LOWORD(v25) = a2;
  if ( *(_DWORD *)(a1 + 2592) )
  {
    v16 = *(_OWORD *)(a1 + 2560);
    v23[0] = *(_OWORD *)(a1 + 2544);
    v23[2] = *(_OWORD *)(a1 + 2576);
    v23[1] = v16;
    v17 = MeasureTextEx(v23, v15);
    v18 = *(_OWORD *)(a1 + 2544);
    a5 = -16777216;
    v19 = *(_OWORD *)(a1 + 2560);
    v24[0] = v18;
    v20 = *(_OWORD *)(a1 + 2576);
    v24[1] = v19;
    v24[2] = v20;
    return DrawTextEx(
             v24,
             v15,
             _mm_unpacklo_ps(
               (__m128)COERCE_UNSIGNED_INT((float)(int)(v26 + (int)(v8 - (int)*(float *)&v17) / 2)),
               (__m128)COERCE_UNSIGNED_INT((float)(int)(v27 + (int)(a6 - (int)*((float *)&v17 + 1)) / 2))).m128_u64[0]);
  }
  else
  {
    v22 = MeasureText(v15, 20i64);
    a5 = -16777216;
    return DrawText(v15, v26 + (int)(v8 - v22) / 2, v27 + (int)(a6 - 20) / 2, 20i64, -16777216);
  }
}


// --- Function: sub_140008F70 ---
__int64 __fastcall sub_140008F70(__int64 a1)
{
  char *v1; // rdi
  char *v2; // r11
  char *v3; // rdx
  char *v4; // r14
  char *v5; // r15
  char *v6; // rbx
  char *v7; // r12
  char *v8; // rax
  __int64 v10; // r9
  int v11; // er8
  char v12; // cl
  char v13; // cl
  char v14; // cl
  char v15; // cl
  char v16; // cl
  char v17; // cl
  char v18; // cl
  __int64 result; // rax

  *(_DWORD *)(a1 + 1900) = 49;
  v1 = &aBcdefghijklmno[-a1];
  v2 = &aBcdefghijklmno[-a1 + 1];
  v3 = &aBcdefghijklmno[-a1 + 2];
  v4 = &aBcdefghijklmno[-a1 + 3];
  v5 = &aBcdefghijklmno[-a1 + 4];
  v6 = &aBcdefghijklmno[-a1 + 5];
  v7 = (char *)&unk_140010E20 - a1;
  v8 = (char *)(a1 + 1850);
  v10 = -1850 - a1;
  v11 = 2;
  do
  {
    if ( (__int64)&v8[v10] >= 49 )
      v12 = 32;
    else
      v12 = v8[(_QWORD)v7 - 1850];
    *(v8 - 2) = v12;
    if ( v11 - 1 >= 49 )
      v13 = 32;
    else
      v13 = v8[(_QWORD)v1 - 1850];
    *(v8 - 1) = v13;
    if ( v11 >= 49 )
      v14 = 32;
    else
      v14 = v8[(_QWORD)v2 - 1850];
    *v8 = v14;
    if ( v11 + 1 >= 49 )
      v15 = 32;
    else
      v15 = v8[(_QWORD)v3 - 1850];
    v8[1] = v15;
    if ( v11 + 2 >= 49 )
      v16 = 32;
    else
      v16 = v8[(_QWORD)v4 - 1850];
    v8[2] = v16;
    if ( v11 + 3 >= 49 )
      v17 = 32;
    else
      v17 = v8[(_QWORD)v5 - 1850];
    v8[3] = v17;
    if ( v11 + 4 >= 49 )
      v18 = 32;
    else
      v18 = v8[(_QWORD)v6 - 1850];
    v8[4] = v18;
    v11 += 7;
    v8 += 7;
  }
  while ( (__int64)&v8[v10] < 49 );
  result = *(int *)(a1 + 1900);
  *(_BYTE *)(result + a1 + 1848) = 0;
  return result;
}


// --- Function: sub_1400090E0 ---
__int64 __fastcall sub_1400090E0(__int64 a1)
{
  *(_DWORD *)(a1 + 1772) = 73;
  *(_BYTE *)(a1 + 1776) = -41;
  *(_DWORD *)(a1 + 1844) = 0;
  return sub_140006640(a1 + 1777);
}


// --- Function: sub_140009110 ---
void __fastcall sub_140009110(__int64 a1)
{
  __int128 v2; // xmm0
  __int64 v3; // xmm1_8
  __int64 v4; // rax
  __int128 v5; // xmm0
  __int128 v6; // [rsp+20h] [rbp-48h] BYREF
  __int64 v7; // [rsp+30h] [rbp-38h]
  char v8[40]; // [rsp+40h] [rbp-28h] BYREF

  if ( *(_DWORD *)(a1 + 2592) )
  {
    if ( *(_QWORD *)(a1 + 2600) )
    {
      v2 = *(_OWORD *)(a1 + 2556);
      LODWORD(v7) = *(_DWORD *)(a1 + 2572);
      v6 = v2;
      UnloadTexture(&v6);
      v3 = *(_QWORD *)(a1 + 2616);
      v6 = *(_OWORD *)(a1 + 2600);
      v7 = v3;
      v4 = LoadTextureFromImage(v8, &v6);
      *(_OWORD *)(a1 + 2556) = *(_OWORD *)v4;
      *(_DWORD *)(a1 + 2572) = *(_DWORD *)(v4 + 16);
      v5 = *(_OWORD *)v4;
      LODWORD(v7) = *(_DWORD *)(v4 + 16);
      v6 = v5;
      SetTextureFilter(&v6, 1i64);
    }
  }
}


// --- Function: sub_1400091C0 ---
unsigned __int8 __fastcall sub_1400091C0(void *a1, int a2, __int64 a3, int a4, int a5)
{
  unsigned int v9; // ebp
  int v10; // er14
  int v11; // esi
  unsigned __int8 result; // al
  int v13; // er8
  char v14; // al
  char v15; // dl
  int v16; // esi
  int v17; // edi
  unsigned int v18; // er11
  int v19; // er8
  char v20; // cl
  char v21; // dl
  int v22; // esi
  unsigned __int8 v23; // cl
  int v24; // edi
  unsigned int v25; // er9
  int v26; // er8
  char v27; // cl
  char v28; // dl
  unsigned __int8 v29; // cl
  int v30; // ebx
  unsigned int v31; // er10
  int v32; // er8
  char v33; // cl
  char v34; // dl
  unsigned __int8 v35; // cl
  int v36; // er11
  unsigned int v37; // er9
  char v38; // cl
  char v39; // dl
  unsigned __int8 v40; // cl
  unsigned int v41; // ecx
  int v42; // er9
  char v43; // bl
  char v44; // cl
  int v45; // esi
  unsigned __int8 v46; // bl
  unsigned int v47; // er8
  char v48; // dl
  char v49; // cl
  unsigned __int8 v50; // dl
  unsigned int v52; // [rsp+70h] [rbp+28h]

  v52 = -2048144789;
  v9 = a5 - 1640531527;
  v10 = a5 ^ 0x7F4A7C15;
  v11 = 0;
  result = (unsigned __int8)memset(a1, 0, a2);
  while ( v11 < a4 )
  {
    v13 = (v9 ^ HIWORD(v9)) + 12345 + 1103515245 * v10;
    v14 = BYTE1(v9) ^ *(_BYTE *)(v11 + a3) ^ HIBYTE(v13);
    v15 = 61 * v11;
    v16 = v11 + 1;
    v17 = v16;
    result = v15 ^ v14;
    v18 = __ROL4__(v13 + v9 + result, (result & 7) + 1);
    if ( result == 127 )
      break;
    if ( result == 49 )
    {
      v19 = (v18 ^ HIWORD(v18)) + 12345 + 1103515245 * v13;
      v20 = BYTE1(v18) ^ *(_BYTE *)(v16 + a3) ^ HIBYTE(v19);
      v21 = 61 * v16;
      v22 = v16 + 1;
      v23 = v21 ^ v20;
      v24 = v23;
      v25 = __ROL4__(v19 + v23 + v18, (v23 & 7) + 1);
      v26 = (v25 ^ HIWORD(v25)) + 12345 + 1103515245 * v19;
      v27 = BYTE1(v25) ^ *(_BYTE *)(v22 + a3) ^ HIBYTE(v26);
      v28 = 61 * v22++;
      v29 = v28 ^ v27;
      v30 = v29;
      v31 = __ROL4__(v26 + v29 + v25, (v29 & 7) + 1);
      v32 = (v31 ^ HIWORD(v31)) + 12345 + 1103515245 * v26;
      v33 = BYTE1(v31) ^ *(_BYTE *)(v22 + a3) ^ HIBYTE(v32);
      v34 = 61 * v22++;
      v35 = v34 ^ v33;
      v36 = v35;
      v37 = __ROL4__(v32 + v35 + v31, (v35 & 7) + 1);
      v10 = (v37 ^ HIWORD(v37)) + 12345 + 1103515245 * v32;
      v38 = BYTE1(v37) ^ *(_BYTE *)(v22 + a3) ^ HIBYTE(v10);
      v39 = 61 * v22;
      v11 = v22 + 1;
      v40 = v39 ^ v38;
      v9 = __ROL4__(v10 + v40 + v37, (v40 & 7) + 1);
      v41 = v24 | ((v30 | ((v36 | (v40 << 8)) << 8)) << 8);
      result = v52 ^ v41;
      v52 = __ROL4__((v52 ^ v41) + 73244475, ((v41 >> 27) & 7) + 3);
    }
    else
    {
      if ( result != 82 )
        return result;
      v42 = 1103515245 * v13 + (v18 ^ HIWORD(v18));
      v43 = BYTE1(v18) ^ *(_BYTE *)(v16 + a3) ^ ((unsigned int)(v42 + 12345) >> 24);
      v44 = 61 * v16;
      v45 = v16 + 1;
      v46 = v44 ^ v43;
      v47 = __ROL4__(v18 + 12345 + v46 + v42, (v46 & 7) + 1);
      v10 = (v47 ^ HIWORD(v47)) - 740551042 + 1103515245 * v42;
      v48 = BYTE1(v47) ^ *(_BYTE *)(v45 + a3) ^ HIBYTE(v10);
      result = v45;
      v49 = 61 * v45;
      v11 = v17 + 2;
      v50 = v49 ^ v48;
      v9 = __ROL4__(v10 + v47 + v50, (v50 & 7) + 1);
      if ( v46 < a2 )
      {
        result = v46;
        *((_BYTE *)a1 + v46) = (17 * v46) ^ ((unsigned int)(v42 + 12345) >> 16) ^ (v52 >> (8 * (v46 & 3))) ^ v50;
      }
    }
  }
  return result;
}


// --- Function: sub_140009540 ---
__int64 __fastcall sub_140009540(int a1, UCHAR *a2, _OWORD *a3, UCHAR *a4, ULONG cbInput, UCHAR **a6, ULONG *a7)
{
  unsigned int v7; // ebx
  UCHAR *v12; // rsi
  UCHAR *v13; // rax
  UCHAR *v14; // rdi
  NTSTATUS v15; // eax
  ULONG *v16; // rcx
  ULONG v17; // eax
  ULONG cbOutput; // [rsp+50h] [rbp-41h] BYREF
  UCHAR pbOutput[4]; // [rsp+54h] [rbp-3Dh] BYREF
  ULONG v21; // [rsp+58h] [rbp-39h] BYREF
  BCRYPT_KEY_HANDLE phKey; // [rsp+60h] [rbp-31h] BYREF
  BCRYPT_ALG_HANDLE phAlgorithm; // [rsp+68h] [rbp-29h] BYREF
  ULONG pcbResult; // [rsp+70h] [rbp-21h] BYREF
  ULONG *v25; // [rsp+78h] [rbp-19h]
  UCHAR pbIV[16]; // [rsp+80h] [rbp-11h] BYREF

  v7 = 0;
  v25 = a7;
  phAlgorithm = 0i64;
  phKey = 0i64;
  *a6 = 0i64;
  *a7 = 0;
  *(_DWORD *)pbOutput = 0;
  pcbResult = 0;
  v12 = 0i64;
  cbOutput = 0;
  v21 = 0;
  if ( BCryptOpenAlgorithmProvider(&phAlgorithm, L"AES", 0i64, 0) >= 0
    && BCryptSetProperty(phAlgorithm, L"ChainingMode", (PUCHAR)L"ChainingModeCBC", 0x20u, 0) >= 0
    && BCryptGetProperty(phAlgorithm, L"ObjectLength", pbOutput, 4u, &pcbResult, 0) >= 0 )
  {
    v13 = (UCHAR *)malloc(*(unsigned int *)pbOutput);
    v12 = v13;
    if ( v13 )
    {
      if ( BCryptGenerateSymmetricKey(phAlgorithm, &phKey, v13, *(ULONG *)pbOutput, a2, 0x20u, 0) >= 0 )
      {
        *(_OWORD *)pbIV = *a3;
        if ( a1 )
        {
          if ( BCryptEncrypt(phKey, a4, cbInput, 0i64, pbIV, 0x10u, 0i64, 0, &cbOutput, 1u) >= 0 )
          {
            v14 = (UCHAR *)malloc(cbOutput);
            if ( v14 )
            {
              *(_OWORD *)pbIV = *a3;
              v15 = BCryptEncrypt(phKey, a4, cbInput, 0i64, pbIV, 0x10u, v14, cbOutput, &v21, 1u);
              goto LABEL_13;
            }
          }
        }
        else if ( BCryptDecrypt(phKey, a4, cbInput, 0i64, pbIV, 0x10u, 0i64, 0, &cbOutput, 1u) >= 0 )
        {
          v14 = (UCHAR *)malloc(cbOutput);
          if ( v14 )
          {
            *(_OWORD *)pbIV = *a3;
            v15 = BCryptDecrypt(phKey, a4, cbInput, 0i64, pbIV, 0x10u, v14, cbOutput, &v21, 1u);
LABEL_13:
            if ( v15 < 0 )
            {
              free(v14);
            }
            else
            {
              v16 = v25;
              v7 = 1;
              v17 = v21;
              *a6 = v14;
              *v16 = v17;
            }
          }
        }
      }
    }
  }
  if ( phKey )
    BCryptDestroyKey(phKey);
  if ( v12 )
    free(v12);
  if ( phAlgorithm )
    BCryptCloseAlgorithmProvider(phAlgorithm, 0);
  return v7;
}


// --- Function: sub_1400097F0 ---
__int64 __fastcall sub_1400097F0(PUCHAR pbSecret, ULONG cbSecret, PUCHAR pbInput, ULONG cbInput, PUCHAR a5)
{
  unsigned int v5; // ebx
  UCHAR *v10; // rdi
  UCHAR *v11; // rax
  UCHAR pbOutput[4]; // [rsp+40h] [rbp-38h] BYREF
  ULONG pcbResult; // [rsp+44h] [rbp-34h] BYREF
  BCRYPT_HASH_HANDLE phHash; // [rsp+48h] [rbp-30h] BYREF
  BCRYPT_HANDLE hObject; // [rsp+50h] [rbp-28h] BYREF

  v5 = 0;
  hObject = 0i64;
  phHash = 0i64;
  *(_DWORD *)pbOutput = 0;
  pcbResult = 0;
  v10 = 0i64;
  if ( BCryptOpenAlgorithmProvider(&hObject, L"SHA256", 0i64, 8u) >= 0
    && BCryptGetProperty(hObject, L"ObjectLength", pbOutput, 4u, &pcbResult, 0) >= 0 )
  {
    v11 = (UCHAR *)malloc(*(unsigned int *)pbOutput);
    v10 = v11;
    if ( v11 )
    {
      if ( BCryptCreateHash(hObject, &phHash, v11, *(ULONG *)pbOutput, pbSecret, cbSecret, 0) >= 0
        && BCryptHashData(phHash, pbInput, cbInput, 0) >= 0
        && BCryptFinishHash(phHash, a5, 0x20u, 0) >= 0 )
      {
        v5 = 1;
      }
    }
  }
  if ( phHash )
    BCryptDestroyHash(phHash);
  if ( v10 )
    free(v10);
  if ( hObject )
    BCryptCloseAlgorithmProvider(hObject, 0);
  return v5;
}


// --- Function: sub_140009930 ---
__int64 __fastcall sub_140009930(__int64 a1, int a2, _DWORD *a3, __int64 a4, _BYTE *a5)
{
  __int64 v7; // rdx
  unsigned __int64 v8; // rax
  unsigned int v9; // ecx
  unsigned int v10; // ecx
  unsigned int v11; // ecx
  unsigned int v12; // ecx
  unsigned __int64 v13; // rax
  unsigned __int64 v14; // rax
  unsigned __int64 v15; // rax
  __int64 v16; // rcx
  unsigned __int64 v17; // rax
  unsigned __int64 v18; // rax
  unsigned __int64 v19; // rax
  unsigned __int64 v20; // rax
  unsigned __int64 v21; // rax
  unsigned __int64 v22; // rax
  unsigned __int64 v23; // rax
  __int64 i; // rdx
  unsigned __int64 v25; // rax
  unsigned int v26; // ecx
  unsigned int v27; // ecx
  unsigned int v28; // ecx
  unsigned int v29; // ecx
  unsigned int v30; // ecx
  unsigned __int64 v31; // rax
  unsigned __int64 v32; // rax
  __int64 v33; // rcx
  __int64 v34; // rcx
  unsigned __int64 v35; // rax
  unsigned __int64 v36; // rax
  unsigned __int64 v37; // rax
  unsigned __int64 v38; // rax
  unsigned __int64 v39; // rax
  unsigned __int64 v40; // rax
  __time64_t v41; // rbx
  unsigned int v42; // eax
  _BYTE *v43; // rsi
  unsigned int v44; // edi
  unsigned int v45; // er15
  int v46; // eax
  void *v47; // rbx
  int v48; // eax
  unsigned __int64 v49; // r14
  __int64 v50; // rcx
  int v51; // eax
  __int64 v52; // rcx
  __int64 v53; // r14
  char *v54; // rax
  char *v55; // rcx
  int v56; // er8
  char v57; // al
  __int64 v58; // rdx
  DWORD CurrentProcessId; // [rsp+30h] [rbp-D0h]
  int v61; // [rsp+50h] [rbp-B0h] BYREF
  void *Block; // [rsp+58h] [rbp-A8h] BYREF
  __int64 v63; // [rsp+60h] [rbp-A0h]
  UCHAR pbBuffer; // [rsp+68h] [rbp-98h] BYREF
  unsigned __int8 v65; // [rsp+69h] [rbp-97h]
  unsigned __int8 v66; // [rsp+6Ah] [rbp-96h]
  unsigned __int8 v67; // [rsp+6Bh] [rbp-95h]
  unsigned __int8 v68; // [rsp+6Ch] [rbp-94h]
  unsigned __int8 v69; // [rsp+6Dh] [rbp-93h]
  unsigned __int8 v70; // [rsp+6Eh] [rbp-92h]
  unsigned __int8 v71; // [rsp+6Fh] [rbp-91h]
  unsigned __int8 v72; // [rsp+70h] [rbp-90h]
  unsigned __int8 v73; // [rsp+71h] [rbp-8Fh]
  unsigned __int8 v74; // [rsp+72h] [rbp-8Eh]
  unsigned __int8 v75; // [rsp+73h] [rbp-8Dh]
  unsigned __int8 v76; // [rsp+74h] [rbp-8Ch]
  unsigned __int8 v77; // [rsp+75h] [rbp-8Bh]
  unsigned __int8 v78; // [rsp+76h] [rbp-8Ah]
  unsigned __int8 v79; // [rsp+77h] [rbp-89h]
  char v80[40]; // [rsp+78h] [rbp-88h] BYREF
  char v81[32]; // [rsp+A0h] [rbp-60h] BYREF
  char v82[80]; // [rsp+C0h] [rbp-40h] BYREF
  char v83[80]; // [rsp+110h] [rbp+10h] BYREF
  char v84[32]; // [rsp+160h] [rbp+60h] BYREF
  char SubStr[64]; // [rsp+180h] [rbp+80h] BYREF
  char Str[640]; // [rsp+1C0h] [rbp+C0h] BYREF
  char Buffer[512]; // [rsp+440h] [rbp+340h] BYREF

  v61 = a2;
  v63 = a1;
  Block = a5;
  *a5 = 0;
  if ( a3 )
  {
    if ( a3[4] )
    {
      if ( a3[18] )
      {
        if ( !a3[20] && BCryptGenRandom(0i64, &pbBuffer, 0x10u, 2u) >= 0 )
        {
          if ( (unsigned int)sub_14000B920(a3, a4, &pbBuffer, v81) )
          {
            if ( (unsigned int)sub_14000B5A0(a3, v81, &pbBuffer, v84) )
            {
              v80[0] = a0123456789abcd[(unsigned __int64)pbBuffer >> 4];
              v80[1] = a0123456789abcd[pbBuffer & 0xF];
              v80[2] = a0123456789abcd[(unsigned __int64)v65 >> 4];
              v80[3] = a0123456789abcd[v65 & 0xF];
              v80[4] = a0123456789abcd[(unsigned __int64)v66 >> 4];
              v80[5] = a0123456789abcd[v66 & 0xF];
              v80[6] = a0123456789abcd[(unsigned __int64)v67 >> 4];
              v80[7] = a0123456789abcd[v67 & 0xF];
              v80[8] = a0123456789abcd[(unsigned __int64)v68 >> 4];
              v80[9] = a0123456789abcd[v68 & 0xF];
              v80[10] = a0123456789abcd[(unsigned __int64)v69 >> 4];
              v80[11] = a0123456789abcd[v69 & 0xF];
              v80[12] = a0123456789abcd[(unsigned __int64)v70 >> 4];
              v80[13] = a0123456789abcd[v70 & 0xF];
              v80[14] = a0123456789abcd[(unsigned __int64)v71 >> 4];
              v80[15] = a0123456789abcd[v71 & 0xF];
              v80[16] = a0123456789abcd[(unsigned __int64)v72 >> 4];
              v80[17] = a0123456789abcd[v72 & 0xF];
              v80[18] = a0123456789abcd[(unsigned __int64)v73 >> 4];
              v80[19] = a0123456789abcd[v73 & 0xF];
              v80[32] = 0;
              v80[20] = a0123456789abcd[(unsigned __int64)v74 >> 4];
              v80[21] = a0123456789abcd[v74 & 0xF];
              v80[22] = a0123456789abcd[(unsigned __int64)v75 >> 4];
              v80[23] = a0123456789abcd[v75 & 0xF];
              v80[24] = a0123456789abcd[(unsigned __int64)v76 >> 4];
              v80[25] = a0123456789abcd[v76 & 0xF];
              v80[26] = a0123456789abcd[(unsigned __int64)v77 >> 4];
              v80[27] = a0123456789abcd[v77 & 0xF];
              v80[28] = a0123456789abcd[(unsigned __int64)v78 >> 4];
              v80[29] = a0123456789abcd[v78 & 0xF];
              v7 = 0i64;
              v80[30] = a0123456789abcd[(unsigned __int64)v79 >> 4];
              v80[31] = a0123456789abcd[v79 & 0xF];
              do
              {
                v8 = (unsigned __int8)v81[v7];
                v83[2 * v7] = a0123456789abcd[v8 >> 4];
                v9 = (unsigned __int8)v81[v7 + 1];
                v83[2 * v7 + 1] = a0123456789abcd[v8 & 0xF];
                v83[2 * v7 + 2] = a0123456789abcd[(unsigned __int64)v9 >> 4];
                LOBYTE(v8) = a0123456789abcd[v9 & 0xF];
                v10 = (unsigned __int8)v81[v7 + 2];
                v83[2 * v7 + 3] = v8;
                v83[2 * v7 + 4] = a0123456789abcd[(unsigned __int64)v10 >> 4];
                LOBYTE(v8) = a0123456789abcd[v10 & 0xF];
                v11 = (unsigned __int8)v81[v7 + 3];
                v83[2 * v7 + 5] = v8;
                v83[2 * v7 + 6] = a0123456789abcd[(unsigned __int64)v11 >> 4];
                LOBYTE(v8) = a0123456789abcd[v11 & 0xF];
                v12 = (unsigned __int8)v81[v7 + 4];
                v83[2 * v7 + 7] = v8;
                v83[2 * v7 + 8] = a0123456789abcd[(unsigned __int64)v12 >> 4];
                v83[2 * v7 + 9] = a0123456789abcd[v12 & 0xF];
                v13 = (unsigned __int8)v81[v7 + 5];
                v83[2 * v7 + 10] = a0123456789abcd[v13 >> 4];
                v83[2 * v7 + 11] = a0123456789abcd[v13 & 0xF];
                v14 = (unsigned __int8)v81[v7 + 6];
                v83[2 * v7 + 12] = a0123456789abcd[v14 >> 4];
                v83[2 * v7 + 13] = a0123456789abcd[v14 & 0xF];
                v15 = (unsigned __int8)v81[v7 + 7];
                v83[2 * v7 + 14] = a0123456789abcd[v15 >> 4];
                v83[2 * v7 + 15] = a0123456789abcd[v15 & 0xF];
                v16 = v81[v7 + 8] & 0xF;
                v83[2 * v7 + 16] = a0123456789abcd[(unsigned __int64)(unsigned __int8)v81[v7 + 8] >> 4];
                v83[2 * v7 + 17] = a0123456789abcd[v16];
                v17 = (unsigned __int8)v81[v7 + 9];
                v83[2 * v7 + 18] = a0123456789abcd[v17 >> 4];
                v83[2 * v7 + 19] = a0123456789abcd[v17 & 0xF];
                v18 = (unsigned __int8)v81[v7 + 10];
                v83[2 * v7 + 20] = a0123456789abcd[v18 >> 4];
                v83[2 * v7 + 21] = a0123456789abcd[v18 & 0xF];
                v19 = (unsigned __int8)v81[v7 + 11];
                v83[2 * v7 + 22] = a0123456789abcd[v19 >> 4];
                v83[2 * v7 + 23] = a0123456789abcd[v19 & 0xF];
                v20 = (unsigned __int8)v81[v7 + 12];
                v83[2 * v7 + 24] = a0123456789abcd[v20 >> 4];
                v83[2 * v7 + 25] = a0123456789abcd[v20 & 0xF];
                v21 = (unsigned __int8)v81[v7 + 13];
                v83[2 * v7 + 26] = a0123456789abcd[v21 >> 4];
                v83[2 * v7 + 27] = a0123456789abcd[v21 & 0xF];
                v22 = (unsigned __int8)v81[v7 + 14];
                v83[2 * v7 + 28] = a0123456789abcd[v22 >> 4];
                v83[2 * v7 + 29] = a0123456789abcd[v22 & 0xF];
                v23 = (unsigned __int8)v81[v7 + 15];
                v83[2 * v7 + 30] = a0123456789abcd[v23 >> 4];
                v83[2 * v7 + 31] = a0123456789abcd[v23 & 0xF];
                v7 += 16i64;
              }
              while ( v7 < 32 );
              v83[64] = 0;
              for ( i = 0i64; i < 32; i += 16i64 )
              {
                v25 = (unsigned __int8)v84[i];
                v82[2 * i] = a0123456789abcd[v25 >> 4];
                v26 = (unsigned __int8)v84[i + 1];
                v82[2 * i + 1] = a0123456789abcd[v25 & 0xF];
                v82[2 * i + 2] = a0123456789abcd[(unsigned __int64)v26 >> 4];
                LOBYTE(v25) = a0123456789abcd[v26 & 0xF];
                v27 = (unsigned __int8)v84[i + 2];
                v82[2 * i + 3] = v25;
                v82[2 * i + 4] = a0123456789abcd[(unsigned __int64)v27 >> 4];
                LOBYTE(v25) = a0123456789abcd[v27 & 0xF];
                v28 = (unsigned __int8)v84[i + 3];
                v82[2 * i + 5] = v25;
                v82[2 * i + 6] = a0123456789abcd[(unsigned __int64)v28 >> 4];
                LOBYTE(v25) = a0123456789abcd[v28 & 0xF];
                v29 = (unsigned __int8)v84[i + 4];
                v82[2 * i + 7] = v25;
                v82[2 * i + 8] = a0123456789abcd[(unsigned __int64)v29 >> 4];
                LOBYTE(v25) = a0123456789abcd[v29 & 0xF];
                v30 = (unsigned __int8)v84[i + 5];
                v82[2 * i + 9] = v25;
                v82[2 * i + 10] = a0123456789abcd[(unsigned __int64)v30 >> 4];
                v82[2 * i + 11] = a0123456789abcd[v30 & 0xF];
                v31 = (unsigned __int8)v84[i + 6];
                v82[2 * i + 12] = a0123456789abcd[v31 >> 4];
                v82[2 * i + 13] = a0123456789abcd[v31 & 0xF];
                v32 = (unsigned __int8)v84[i + 7];
                v82[2 * i + 14] = a0123456789abcd[v32 >> 4];
                v82[2 * i + 15] = a0123456789abcd[v32 & 0xF];
                v33 = v84[i + 8] & 0xF;
                v82[2 * i + 16] = a0123456789abcd[(unsigned __int64)(unsigned __int8)v84[i + 8] >> 4];
                v82[2 * i + 17] = a0123456789abcd[v33];
                v34 = v84[i + 9] & 0xF;
                v82[2 * i + 18] = a0123456789abcd[(unsigned __int64)(unsigned __int8)v84[i + 9] >> 4];
                v82[2 * i + 19] = a0123456789abcd[v34];
                v35 = (unsigned __int8)v84[i + 10];
                v82[2 * i + 20] = a0123456789abcd[v35 >> 4];
                v82[2 * i + 21] = a0123456789abcd[v35 & 0xF];
                v36 = (unsigned __int8)v84[i + 11];
                v82[2 * i + 22] = a0123456789abcd[v36 >> 4];
                v82[2 * i + 23] = a0123456789abcd[v36 & 0xF];
                v37 = (unsigned __int8)v84[i + 12];
                v82[2 * i + 24] = a0123456789abcd[v37 >> 4];
                v82[2 * i + 25] = a0123456789abcd[v37 & 0xF];
                v38 = (unsigned __int8)v84[i + 13];
                v82[2 * i + 26] = a0123456789abcd[v38 >> 4];
                v82[2 * i + 27] = a0123456789abcd[v38 & 0xF];
                v39 = (unsigned __int8)v84[i + 14];
                v82[2 * i + 28] = a0123456789abcd[v39 >> 4];
                v82[2 * i + 29] = a0123456789abcd[v39 & 0xF];
                v40 = (unsigned __int8)v84[i + 15];
                v82[2 * i + 30] = a0123456789abcd[v40 >> 4];
                v82[2 * i + 31] = a0123456789abcd[v40 & 0xF];
              }
              v82[64] = 0;
              v41 = time64(0i64);
              CurrentProcessId = GetCurrentProcessId();
              v42 = sprintf_s(
                      Buffer,
                      0x1FFui64,
                      "{\"phase\":1,\"nonce\":\"%s\",\"um_attest\":\"%s\",\"km_attest\":\"%s\",\"pid\":%lu,\"ts\":%llu,\""
                      "client_build\":\"%s\"}",
                      v80,
                      v83,
                      v82,
                      CurrentProcessId,
                      v41,
                      "CHIBILE-R3-20260615");
              v43 = Block;
              v44 = 0;
              v45 = v61;
              if ( v42 - 1 <= 0x1FE )
              {
                Block = 0i64;
                v61 = 0;
                v46 = sub_14000A760(v63, v45, Buffer, v42, &pbBuffer, &Block, &v61);
                v47 = Block;
                if ( v46 )
                {
                  if ( !Block )
                    return v44;
                  if ( v61 > 4 && *(_DWORD *)Block == 827146819 )
                  {
                    v48 = v61 - 4;
                    if ( v61 - 4 > 639 )
                      v48 = 639;
                    v49 = v48;
                    memcpy(Str, (char *)Block + 4, v48);
                    if ( v49 >= 0x280 )
                    {
                      _report_rangecheckfailure(v50);
                      JUMPOUT(0x14000A311i64);
                    }
                    Str[v49] = 0;
                    v51 = sprintf_s(SubStr, 0x3Fui64, "\"%s\":\"", "sid");
                    if ( v51 > 0 )
                    {
                      v53 = v51;
                      if ( (unsigned __int64)v51 >= 0x40 )
                      {
                        _report_rangecheckfailure(v52);
                        __debugbreak();
                      }
                      SubStr[v51] = 0;
                      v54 = strstr(Str, SubStr);
                      if ( v54 )
                      {
                        v55 = &v54[v53];
                        v56 = 0;
                        v57 = v54[v53];
                        if ( v57 )
                        {
                          v58 = 0i64;
                          do
                          {
                            if ( v57 == 34 )
                              break;
                            if ( v58 >= 32 )
                              break;
                            ++v55;
                            v43[v58] = v57;
                            ++v56;
                            ++v58;
                            v57 = *v55;
                          }
                          while ( *v55 );
                        }
                        v43[v56] = 0;
                        LOBYTE(v44) = *v55 == 34;
                      }
                    }
                  }
                }
                if ( v47 )
                  free(v47);
                return v44;
              }
            }
          }
        }
      }
    }
  }
  return 0i64;
}


// --- Function: sub_14000A320 ---
void *__fastcall sub_14000A320(__int64 a1, unsigned int a2, const char *a3, const char *a4, const char *a5, int *a6)
{
  __time64_t v10; // rax
  unsigned int v11; // eax
  void *v12; // rdi
  int v13; // eax
  char *v14; // rbx
  int v15; // eax
  void *v16; // rax
  int v18; // [rsp+50h] [rbp-B0h] BYREF
  void *Block; // [rsp+58h] [rbp-A8h] BYREF
  UCHAR pbBuffer; // [rsp+60h] [rbp-A0h] BYREF
  unsigned __int8 v21; // [rsp+61h] [rbp-9Fh]
  unsigned __int8 v22; // [rsp+62h] [rbp-9Eh]
  unsigned __int8 v23; // [rsp+63h] [rbp-9Dh]
  unsigned __int8 v24; // [rsp+64h] [rbp-9Ch]
  unsigned __int8 v25; // [rsp+65h] [rbp-9Bh]
  unsigned __int8 v26; // [rsp+66h] [rbp-9Ah]
  unsigned __int8 v27; // [rsp+67h] [rbp-99h]
  unsigned __int8 v28; // [rsp+68h] [rbp-98h]
  unsigned __int8 v29; // [rsp+69h] [rbp-97h]
  unsigned __int8 v30; // [rsp+6Ah] [rbp-96h]
  unsigned __int8 v31; // [rsp+6Bh] [rbp-95h]
  unsigned __int8 v32; // [rsp+6Ch] [rbp-94h]
  unsigned __int8 v33; // [rsp+6Dh] [rbp-93h]
  unsigned __int8 v34; // [rsp+6Eh] [rbp-92h]
  unsigned __int8 v35; // [rsp+6Fh] [rbp-91h]
  char v36[48]; // [rsp+70h] [rbp-90h] BYREF
  char Buffer[1024]; // [rsp+A0h] [rbp-60h] BYREF

  *a6 = 0;
  if ( BCryptGenRandom(0i64, &pbBuffer, 0x10u, 2u) >= 0 )
  {
    v36[0] = a0123456789abcd[(unsigned __int64)pbBuffer >> 4];
    v36[1] = a0123456789abcd[pbBuffer & 0xF];
    v36[2] = a0123456789abcd[(unsigned __int64)v21 >> 4];
    v36[3] = a0123456789abcd[v21 & 0xF];
    v36[4] = a0123456789abcd[(unsigned __int64)v22 >> 4];
    v36[5] = a0123456789abcd[v22 & 0xF];
    v36[6] = a0123456789abcd[(unsigned __int64)v23 >> 4];
    v36[7] = a0123456789abcd[v23 & 0xF];
    v36[8] = a0123456789abcd[(unsigned __int64)v24 >> 4];
    v36[9] = a0123456789abcd[v24 & 0xF];
    v36[10] = a0123456789abcd[(unsigned __int64)v25 >> 4];
    v36[11] = a0123456789abcd[v25 & 0xF];
    v36[12] = a0123456789abcd[(unsigned __int64)v26 >> 4];
    v36[13] = a0123456789abcd[v26 & 0xF];
    v36[14] = a0123456789abcd[(unsigned __int64)v27 >> 4];
    v36[15] = a0123456789abcd[v27 & 0xF];
    v36[16] = a0123456789abcd[(unsigned __int64)v28 >> 4];
    v36[17] = a0123456789abcd[v28 & 0xF];
    v36[18] = a0123456789abcd[(unsigned __int64)v29 >> 4];
    v36[19] = a0123456789abcd[v29 & 0xF];
    v36[32] = 0;
    v36[20] = a0123456789abcd[(unsigned __int64)v30 >> 4];
    v36[21] = a0123456789abcd[v30 & 0xF];
    v36[22] = a0123456789abcd[(unsigned __int64)v31 >> 4];
    v36[23] = a0123456789abcd[v31 & 0xF];
    v36[24] = a0123456789abcd[(unsigned __int64)v32 >> 4];
    v36[25] = a0123456789abcd[v32 & 0xF];
    v36[26] = a0123456789abcd[(unsigned __int64)v33 >> 4];
    v36[27] = a0123456789abcd[v33 & 0xF];
    v36[28] = a0123456789abcd[(unsigned __int64)v34 >> 4];
    v36[29] = a0123456789abcd[v34 & 0xF];
    v36[30] = a0123456789abcd[(unsigned __int64)v35 >> 4];
    v36[31] = a0123456789abcd[v35 & 0xF];
    v10 = time64(0i64);
    v11 = sprintf_s(
            Buffer,
            0x3FFui64,
            "{\"phase\":2,\"nonce\":\"%s\",\"sid\":\"%s\",\"typed_um\":\"%s\",\"typed_km\":\"%s\",\"ts\":%llu,\"client_build\":\"%s\"}",
            v36,
            a3,
            a4,
            a5,
            v10,
            "CHIBILE-R3-20260615");
    if ( v11 - 1 <= 0x3FE )
    {
      Block = 0i64;
      v18 = 0;
      v12 = 0i64;
      v13 = sub_14000A760(a1, a2, Buffer, v11, &pbBuffer, &Block, &v18);
      v14 = (char *)Block;
      if ( v13 )
      {
        if ( !Block )
          return v12;
        if ( v18 > 4 && *(_DWORD *)Block == 843465283 )
        {
          v15 = v18 - 4;
          *a6 = v18 - 4;
          v16 = malloc(v15);
          v12 = v16;
          if ( v16 )
            memcpy(v16, v14 + 4, *a6);
          else
            *a6 = 0;
        }
      }
      if ( v14 )
        free(v14);
      return v12;
    }
  }
  return 0i64;
}


// --- Function: sub_14000A680 ---
__int64 __fastcall sub_14000A680(SOCKET s, __int64 a2, int a3)
{
  int v3; // ebx
  int v7; // eax

  v3 = 0;
  if ( a3 <= 0 )
    return 1i64;
  while ( 1 )
  {
    v7 = recv(s, (char *)(a2 + v3), a3 - v3, 0);
    if ( v7 <= 0 )
      break;
    v3 += v7;
    if ( v3 >= a3 )
      return 1i64;
  }
  return 0i64;
}


// --- Function: sub_14000A6F0 ---
__int64 __fastcall sub_14000A6F0(SOCKET s, __int64 a2, int a3)
{
  int v3; // ebx
  int v7; // eax

  v3 = 0;
  if ( a3 <= 0 )
    return 1i64;
  while ( 1 )
  {
    v7 = send(s, (const char *)(a2 + v3), a3 - v3, 0);
    if ( v7 <= 0 )
      break;
    v3 += v7;
    if ( v3 >= a3 )
      return 1i64;
  }
  return 0i64;
}


// --- Function: sub_14000A760 ---
__int64 __fastcall sub_14000A760(
        const CHAR *a1,
        unsigned int a2,
        const void *a3,
        int a4,
        _OWORD *a5,
        UCHAR **a6,
        _DWORD *a7)
{
  UCHAR *v7; // r14
  UCHAR *v9; // r12
  UCHAR *v10; // r13
  size_t v11; // rbx
  void *v12; // rax
  __int128 *v13; // rcx
  int v14; // edi
  __int64 v15; // rdx
  char *v16; // rax
  __int128 v17; // xmm0
  __int128 v18; // xmm0
  __int128 v19; // xmm1
  __int128 v20; // xmm0
  __int128 v21; // xmm1
  __int128 v22; // xmm0
  __int128 v23; // xmm1
  __int128 v24; // xmm0
  __int128 v25; // xmm1
  size_t v26; // rsi
  int v27; // ebx
  char *v28; // rax
  char *v29; // rcx
  UCHAR *v30; // rdx
  __int64 v31; // rdi
  __int128 v32; // xmm0
  void *v33; // rdx
  BCRYPT_ALG_HANDLE v34; // rdi
  SOCKET v35; // rax
  SOCKET v36; // rsi
  int v37; // edi
  int v38; // eax
  int v39; // edi
  int v40; // eax
  int v41; // edi
  UCHAR *v42; // rax
  UCHAR *v43; // rdi
  int v44; // ebx
  ULONG pcbResult; // [rsp+50h] [rbp-B0h] BYREF
  char optval[4]; // [rsp+54h] [rbp-ACh] BYREF
  BCRYPT_ALG_HANDLE phAlgorithm; // [rsp+58h] [rbp-A8h] BYREF
  unsigned int v49; // [rsp+60h] [rbp-A0h]
  unsigned int v50; // [rsp+64h] [rbp-9Ch]
  UCHAR *v51; // [rsp+68h] [rbp-98h] BYREF
  void *Src; // [rsp+70h] [rbp-90h] BYREF
  _OWORD *v53; // [rsp+78h] [rbp-88h]
  void *Block; // [rsp+80h] [rbp-80h]
  PCSTR pNodeName; // [rsp+88h] [rbp-78h]
  UCHAR **v56; // [rsp+90h] [rbp-70h]
  _DWORD *v57; // [rsp+98h] [rbp-68h]
  ADDRINFOA pPaddingInfo; // [rsp+A0h] [rbp-60h] BYREF
  struct WSAData WSAData; // [rsp+D0h] [rbp-30h] BYREF
  BCRYPT_KEY_HANDLE phKey[2]; // [rsp+270h] [rbp+170h] BYREF
  UCHAR v61[16]; // [rsp+280h] [rbp+180h] BYREF
  UCHAR pbBuffer[32]; // [rsp+290h] [rbp+190h] BYREF
  UCHAR pbSecret[32]; // [rsp+2B0h] [rbp+1B0h] BYREF
  UCHAR v64[32]; // [rsp+2D0h] [rbp+1D0h] BYREF
  __int128 Buf1[2]; // [rsp+2F0h] [rbp+1F0h] BYREF
  UCHAR v66[112]; // [rsp+310h] [rbp+210h] BYREF
  _WORD pbInput[4]; // [rsp+380h] [rbp+280h] BYREF
  int v68; // [rsp+388h] [rbp+288h]
  __int64 v69; // [rsp+38Ch] [rbp+28Ch]
  int v70; // [rsp+394h] [rbp+294h]
  __int16 v71; // [rsp+398h] [rbp+298h]
  char v72; // [rsp+39Ah] [rbp+29Ah]
  char v73; // [rsp+39Bh] [rbp+29Bh] BYREF
  UCHAR pbOutput[256]; // [rsp+4A0h] [rbp+3A0h] BYREF

  v7 = 0i64;
  pNodeName = a1;
  v9 = 0i64;
  v10 = 0i64;
  *a6 = 0i64;
  v11 = a4;
  v50 = a2;
  *a7 = 0;
  v57 = a7;
  v53 = a5;
  v56 = a6;
  Src = 0i64;
  v51 = 0i64;
  *(_DWORD *)optval = 0;
  v49 = 0;
  if ( BCryptGenRandom(0i64, pbBuffer, 0x20u, 2u) >= 0
    && BCryptGenRandom(0i64, pbSecret, 0x20u, 2u) >= 0
    && BCryptGenRandom(0i64, v64, 0x20u, 2u) >= 0
    && BCryptGenRandom(0i64, v61, 0x10u, 2u) >= 0 )
  {
    v12 = malloc(v11);
    Block = v12;
    if ( v12 )
    {
      memcpy(v12, a3, v11);
      sub_14000AFD0(Block, (unsigned int)v11, v64, a5);
      if ( (unsigned int)sub_140009540(1, pbBuffer, v61, (UCHAR *)Block, v11, (UCHAR **)&Src, (ULONG *)optval) )
      {
        v13 = (__int128 *)&unk_1400111A0;
        v71 = 1;
        v14 = 0;
        v15 = 2i64;
        *(_OWORD *)v66 = *(_OWORD *)pbBuffer;
        v72 = 1;
        v16 = &v73;
        *(_OWORD *)&v66[16] = *(_OWORD *)&pbBuffer[16];
        phAlgorithm = 0i64;
        *(_OWORD *)&v66[32] = *(_OWORD *)pbSecret;
        phKey[0] = 0i64;
        *(_OWORD *)&v66[48] = *(_OWORD *)&pbSecret[16];
        pcbResult = 0;
        *(_OWORD *)&v66[64] = *(_OWORD *)v64;
        v17 = *a5;
        strcpy((char *)pbInput, "RSA1");
        *(_OWORD *)&v66[80] = *(_OWORD *)&v64[16];
        *(_OWORD *)&v66[96] = v17;
        HIBYTE(pbInput[2]) = 8;
        pbInput[3] = 0;
        v68 = 3;
        v69 = 256i64;
        v70 = 0;
        do
        {
          v16 += 128;
          v18 = *v13;
          v19 = v13[1];
          v13 += 8;
          *((_OWORD *)v16 - 8) = v18;
          v20 = *(v13 - 6);
          *((_OWORD *)v16 - 7) = v19;
          v21 = *(v13 - 5);
          *((_OWORD *)v16 - 6) = v20;
          v22 = *(v13 - 4);
          *((_OWORD *)v16 - 5) = v21;
          v23 = *(v13 - 3);
          *((_OWORD *)v16 - 4) = v22;
          v24 = *(v13 - 2);
          *((_OWORD *)v16 - 3) = v23;
          v25 = *(v13 - 1);
          *((_OWORD *)v16 - 2) = v24;
          *((_OWORD *)v16 - 1) = v25;
          --v15;
        }
        while ( v15 );
        *(_QWORD *)&pPaddingInfo.ai_flags = L"SHA256";
        *(_OWORD *)&pPaddingInfo.ai_socktype = 0i64;
        if ( BCryptOpenAlgorithmProvider(&phAlgorithm, L"RSA", 0i64, 0) >= 0
          && BCryptImportKeyPair(phAlgorithm, 0i64, L"RSAPUBLICBLOB", phKey, (PUCHAR)pbInput, 0x11Bu, 0) >= 0
          && BCryptEncrypt(phKey[0], v66, 0x70u, &pPaddingInfo, 0i64, 0, pbOutput, 0x100u, &pcbResult, 4u) >= 0 )
        {
          LOBYTE(v14) = pcbResult == 256;
        }
        if ( phKey[0] )
          BCryptDestroyKey(phKey[0]);
        if ( phAlgorithm )
          BCryptCloseAlgorithmProvider(phAlgorithm, 0);
        if ( v14 )
        {
          v26 = *(int *)optval;
          v27 = *(_DWORD *)optval + 324;
          if ( *(_DWORD *)optval + 324 <= 0x10000 )
          {
            v28 = (char *)malloc(v27);
            v9 = (UCHAR *)v28;
            if ( v28 )
            {
              *(_DWORD *)v28 = 843858499;
              v29 = v28 + 20;
              v30 = pbOutput;
              v31 = 2i64;
              *(_OWORD *)(v28 + 4) = *v53;
              do
              {
                v29 += 128;
                v32 = *(_OWORD *)v30;
                v30 += 128;
                *((_OWORD *)v29 - 8) = v32;
                *((_OWORD *)v29 - 7) = *((_OWORD *)v30 - 7);
                *((_OWORD *)v29 - 6) = *((_OWORD *)v30 - 6);
                *((_OWORD *)v29 - 5) = *((_OWORD *)v30 - 5);
                *((_OWORD *)v29 - 4) = *((_OWORD *)v30 - 4);
                *((_OWORD *)v29 - 3) = *((_OWORD *)v30 - 3);
                *((_OWORD *)v29 - 2) = *((_OWORD *)v30 - 2);
                *((_OWORD *)v29 - 1) = *((_OWORD *)v30 - 1);
                --v31;
              }
              while ( v31 );
              v33 = Src;
              *(_OWORD *)(v28 + 276) = *(_OWORD *)v61;
              memcpy(v28 + 292, v33, v26);
              if ( (unsigned int)sub_1400097F0(pbSecret, 0x20u, v9, v27 - 32, (PUCHAR)Buf1) )
              {
                *(_OWORD *)&v9[v27 - 32] = Buf1[0];
                *(_OWORD *)&v9[v27 - 16] = Buf1[1];
                if ( !WSAStartup(0x202u, &WSAData) )
                {
                  phAlgorithm = 0i64;
                  *(_DWORD *)optval = 6000;
                  *(_QWORD *)&pPaddingInfo.ai_flags = 0x200000000i64;
                  memset(&pPaddingInfo.ai_addrlen, 0, 32);
                  *(_QWORD *)&pPaddingInfo.ai_socktype = 0x600000001i64;
                  sprintf_s((char *const)phKey, 0x10ui64, "%d", v50);
                  if ( !getaddrinfo(pNodeName, (PCSTR)phKey, &pPaddingInfo, (PADDRINFOA *)&phAlgorithm) )
                  {
                    v34 = phAlgorithm;
                    if ( phAlgorithm )
                    {
                      do
                      {
                        v35 = socket(*((_DWORD *)v34 + 1), *((_DWORD *)v34 + 2), *((_DWORD *)v34 + 3));
                        v36 = v35;
                        if ( v35 != -1i64 )
                        {
                          setsockopt(v35, 0xFFFF, 4102, optval, 4);
                          setsockopt(v36, 0xFFFF, 4101, optval, 4);
                          if ( !connect(v36, *((const struct sockaddr **)v34 + 4), *((_DWORD *)v34 + 4)) )
                            break;
                          closesocket(v36);
                          v36 = -1i64;
                        }
                        v34 = (BCRYPT_ALG_HANDLE)*((_QWORD *)v34 + 5);
                      }
                      while ( v34 );
                      freeaddrinfo((PADDRINFOA)phAlgorithm);
                      if ( v36 != -1i64 )
                      {
                        pcbResult = v27;
                        v37 = 0;
                        while ( 1 )
                        {
                          v38 = send(v36, &optval[v37 - 4], 4 - v37, 0);
                          if ( v38 <= 0 )
                            break;
                          v37 += v38;
                          if ( v37 >= 4 )
                          {
                            if ( (unsigned int)sub_14000A6F0(v36, (__int64)v9, v27) )
                            {
                              *(_DWORD *)optval = 0;
                              v39 = 0;
                              while ( 1 )
                              {
                                v40 = recv(v36, &optval[v39 - 4], 4 - v39, 0);
                                if ( v40 <= 0 )
                                  break;
                                v39 += v40;
                                if ( v39 >= 4 )
                                {
                                  v41 = (unsigned __int8)pcbResult | ((BYTE1(pcbResult) | (HIWORD(pcbResult) << 8)) << 8);
                                  if ( (unsigned int)(v41 - 52) <= 0xBFFFCC )
                                  {
                                    v42 = (UCHAR *)malloc(v41);
                                    v10 = v42;
                                    if ( v42 )
                                    {
                                      if ( (unsigned int)sub_14000A680(v36, (__int64)v42, v41)
                                        && *(_DWORD *)v10 == 844251715
                                        && (unsigned int)sub_1400097F0(pbSecret, 0x20u, v10, v41 - 32, (PUCHAR)Buf1)
                                        && !memcmp(Buf1, &v10[v41 - 32], 0x20ui64) )
                                      {
                                        if ( (unsigned int)sub_140009540(
                                                             0,
                                                             pbBuffer,
                                                             v10 + 4,
                                                             v10 + 20,
                                                             v41 - 52,
                                                             &v51,
                                                             (ULONG *)optval) )
                                        {
                                          v43 = v51;
                                          v44 = *(_DWORD *)optval;
                                          sub_14000AFD0(v51, *(unsigned int *)optval, v64, v53);
                                          v49 = 1;
                                          *v56 = v43;
                                          *v57 = v44;
                                        }
                                        else
                                        {
                                          v7 = v51;
                                        }
                                      }
                                    }
                                  }
                                  goto LABEL_47;
                                }
                              }
                            }
                            break;
                          }
                        }
LABEL_47:
                        closesocket(v36);
                      }
                    }
                  }
                  WSACleanup();
                }
              }
            }
          }
        }
      }
      free(Block);
      if ( Src )
        free(Src);
      if ( v9 )
        free(v9);
      if ( v10 )
        free(v10);
      if ( v7 )
        free(v7);
    }
  }
  memset(v66, 0, sizeof(v66));
  memset(pbBuffer, 0, sizeof(pbBuffer));
  memset(pbSecret, 0, sizeof(pbSecret));
  memset(v64, 0, sizeof(v64));
  return v49;
}


// --- Function: sub_14000AFD0 ---
void __fastcall sub_14000AFD0(__int64 a1, int a2, UCHAR *a3, __int128 *a4)
{
  __int64 v5; // rdi
  __int64 v7; // r14
  __int64 v8; // rbx
  UCHAR *v9; // rbp
  UCHAR *v10; // rax
  __int64 i; // rcx
  UCHAR v12; // al
  __int64 v13; // [rsp+0h] [rbp-D8h] BYREF
  UCHAR pbOutput[4]; // [rsp+40h] [rbp-98h] BYREF
  BCRYPT_HASH_HANDLE phHash; // [rsp+48h] [rbp-90h] BYREF
  BCRYPT_ALG_HANDLE phAlgorithm; // [rsp+50h] [rbp-88h] BYREF
  ULONG pcbResult; // [rsp+58h] [rbp-80h] BYREF
  UCHAR v18[32]; // [rsp+60h] [rbp-78h] BYREF
  __int128 pbInput; // [rsp+80h] [rbp-58h] BYREF
  __int64 v20; // [rsp+90h] [rbp-48h]
  __int64 v21; // [rsp+98h] [rbp-40h]

  if ( a2 > 0 )
  {
    v5 = a2;
    pbInput = *a4;
    v7 = 0i64;
    v8 = 0i64;
    do
    {
      v20 = v7;
      phAlgorithm = 0i64;
      phHash = 0i64;
      *(_DWORD *)pbOutput = 0;
      v9 = 0i64;
      pcbResult = 0;
      if ( BCryptOpenAlgorithmProvider(&phAlgorithm, L"SHA256", 0i64, 8u) >= 0
        && BCryptGetProperty(phAlgorithm, L"ObjectLength", pbOutput, 4u, &pcbResult, 0) >= 0 )
      {
        v10 = (UCHAR *)malloc(*(unsigned int *)pbOutput);
        v9 = v10;
        if ( v10 )
        {
          if ( BCryptCreateHash(phAlgorithm, &phHash, v10, *(ULONG *)pbOutput, a3, 0x20u, 0) >= 0
            && BCryptHashData(phHash, (PUCHAR)&pbInput, 0x18u, 0) >= 0 )
          {
            BCryptFinishHash(phHash, v18, 0x20u, 0);
          }
        }
      }
      if ( phHash )
        BCryptDestroyHash(phHash);
      if ( v9 )
        free(v9);
      if ( phAlgorithm )
        BCryptCloseAlgorithmProvider(phAlgorithm, 0);
      for ( i = 0i64; i < 32; i += 4i64 )
      {
        if ( v8 >= v5 )
          break;
        *(_BYTE *)(v8 + a1) ^= v18[i];
        if ( ++v8 >= v5 )
          break;
        *(_BYTE *)(v8 + a1) ^= v18[i + 1];
        if ( ++v8 >= v5 )
          break;
        *(_BYTE *)(v8 + a1) ^= v18[i + 2];
        if ( ++v8 >= v5 )
          break;
        v12 = v18[i + 3];
        *(_BYTE *)(v8 + a1) ^= v12;
        ++v8;
      }
      ++v7;
    }
    while ( v8 < v5 );
    sub_14000BA30((unsigned __int64)&v13 ^ v21);
  }
}


// --- Function: sub_14000B1C0 ---
__int64 __fastcall sub_14000B1C0(__int64 a1)
{
  CHAR v3; // al
  CHAR *v4; // rdx
  CHAR *i; // rcx
  char v6; // al
  __int64 v7; // rcx
  HMODULE LibraryA; // rax
  HMODULE v9; // rdi
  FARPROC ProcAddress; // rax
  unsigned __int64 v11; // rdx
  __int64 v12; // rax
  HANDLE FileW; // rax
  void *v14; // rsi
  DWORD CurrentProcessId; // eax
  __int64 v16; // rcx
  DWORD v17; // er14
  __int64 v18; // rdi
  unsigned __int64 v19; // rdi
  unsigned __int64 v20; // r8
  DWORD BytesReturned; // [rsp+40h] [rbp-C0h] BYREF
  _BYTE OutBuffer[21]; // [rsp+48h] [rbp-B8h] BYREF
  LARGE_INTEGER PerformanceCount; // [rsp+60h] [rbp-A0h] BYREF
  __int64 v24; // [rsp+68h] [rbp-98h]
  __int128 v25; // [rsp+70h] [rbp-90h] BYREF
  DWORD InBuffer; // [rsp+80h] [rbp-80h] BYREF
  __int64 v27; // [rsp+84h] [rbp-7Ch]
  __int128 v28; // [rsp+8Ch] [rbp-74h]
  __int128 v29; // [rsp+9Ch] [rbp-64h]
  CHAR String2[16]; // [rsp+B0h] [rbp-50h] BYREF
  CHAR Filename[272]; // [rsp+C0h] [rbp-40h] BYREF
  CHAR String1[272]; // [rsp+1D0h] [rbp+D0h] BYREF

  *(_QWORD *)a1 = 0i64;
  *(_QWORD *)(a1 + 8) = 0i64;
  *(_DWORD *)(a1 + 16) = 0;
  *(_QWORD *)(a1 + 64) = 0i64;
  *(_QWORD *)(a1 + 72) = 0i64;
  *(_QWORD *)(a1 + 24) = 0i64;
  *(_QWORD *)(a1 + 32) = 0i64;
  *(_QWORD *)(a1 + 40) = 0i64;
  *(_QWORD *)(a1 + 48) = 0i64;
  *(_DWORD *)(a1 + 56) = 0;
  *(_DWORD *)(a1 + 80) = 0;
  hObject = CreateMutexA(0i64, 1, "Global\\CHIBILE_SINGLE_INSTANCE");
  if ( GetLastError() == 183 )
  {
    if ( hObject )
    {
      CloseHandle(hObject);
      return 1i64;
    }
    return 1i64;
  }
  memset(Filename, 0, 0x104ui64);
  GetModuleFileNameA(0i64, Filename, 0x103u);
  v3 = Filename[0];
  v4 = Filename;
  for ( i = Filename; v3; ++i )
  {
    if ( v3 == 92 || v3 == 47 )
      v4 = i;
    v3 = i[1];
  }
  v4[1] = 0;
  *(_OWORD *)String2 = 0i64;
  v6 = 42;
  v7 = 0i64;
  do
  {
    String2[v7++] = v6 ^ 0x4F;
    v6 = byte_140480FE0[v7];
  }
  while ( v6 );
  lstrcpynA(String1, Filename, 260);
  lstrcatA(String1, String2);
  LibraryA = LoadLibraryA(String1);
  v9 = LibraryA;
  if ( !LibraryA )
    return 1i64;
  *(_QWORD *)a1 = LibraryA;
  ProcAddress = GetProcAddress(LibraryA, (LPCSTR)1);
  if ( !ProcAddress )
  {
    FreeLibrary(v9);
    *(_QWORD *)a1 = 0i64;
    return 1i64;
  }
  *(_QWORD *)(a1 + 8) = ProcAddress;
  *(_DWORD *)(a1 + 16) = 1;
  if ( ((__int64 (__fastcall *)(_QWORD, _QWORD, _QWORD, _QWORD))ProcAddress)(0i64, 0i64, 0i64, 0i64) != 1 )
    return 1i64;
  QueryPerformanceCounter(&PerformanceCount);
  v11 = PerformanceCount.QuadPart ^ ((unsigned __int64)GetCurrentProcessId() << 32);
  *(_QWORD *)(a1 + 24) = v11;
  v12 = (*(__int64 (__fastcall **)(__int64, unsigned __int64, _QWORD))(a1 + 8))(7i64, v11, 0i64);
  if ( !v12 )
    return 4i64;
  *(_QWORD *)(a1 + 48) = v12;
  *(_DWORD *)(a1 + 56) = 1;
  FileW = CreateFileW(L"\\\\.\\EacShield", 0xC0000000, 0, 0i64, 3u, 0, 0i64);
  v14 = FileW;
  if ( FileW == (HANDLE)-1i64 )
    return 7i64;
  *(_QWORD *)(a1 + 64) = FileW;
  *(_DWORD *)(a1 + 72) = 1;
  CurrentProcessId = GetCurrentProcessId();
  v16 = *(_QWORD *)(a1 + 24);
  v17 = CurrentProcessId;
  v28 = xmmword_140483090;
  v27 = v16;
  BytesReturned = 0;
  InBuffer = CurrentProcessId;
  v29 = xmmword_1404830A0;
  memset(OutBuffer, 0, sizeof(OutBuffer));
  if ( !DeviceIoControl(v14, 0x22E000u, &InBuffer, 0x2Cu, OutBuffer, 0x15u, &BytesReturned, 0i64) )
    return 7i64;
  if ( BytesReturned < 0x15 )
    return 7i64;
  if ( !OutBuffer[12] )
    return 7i64;
  if ( *(_DWORD *)OutBuffer != v17 )
    return 7i64;
  v18 = *(_QWORD *)(a1 + 24);
  if ( *(_QWORD *)&OutBuffer[13] != v18 )
    return 7i64;
  v24 = 0i64;
  v19 = v18 ^ 0xFEEDFACECAFEBABEui64;
  PerformanceCount.QuadPart = v19;
  v25 = 0i64;
  if ( !DeviceIoControl(v14, 0x22E008u, &PerformanceCount, 0x10u, &v25, 0x10u, &BytesReturned, 0i64) )
    return 7i64;
  if ( !*((_QWORD *)&v25 + 1) )
    return 7i64;
  v20 = 0x94D049BB133111EBui64
      * ((0xBF58476D1CE4E5B9ui64 * (*(_QWORD *)(a1 + 24) ^ v19 ^ v17 ^ ((*(_QWORD *)(a1 + 24) ^ v19 ^ v17) >> 30))) ^ ((0xBF58476D1CE4E5B9ui64 * (*(_QWORD *)(a1 + 24) ^ v19 ^ v17 ^ ((*(_QWORD *)(a1 + 24) ^ v19 ^ v17) >> 30))) >> 27));
  if ( *((_QWORD *)&v25 + 1) != (v20 ^ (v20 >> 31)) )
    return 7i64;
  *(_DWORD *)(a1 + 76) = 0x40000000;
  return 0i64;
}


// --- Function: sub_14000B5A0 ---
__int64 __fastcall sub_14000B5A0(__int64 a1, __int128 *a2, __int128 *a3, _OWORD *a4)
{
  void *v5; // rcx
  __int128 v6; // xmm1
  __int128 v7; // xmm0
  __int64 result; // rax
  __int128 v9; // xmm1
  DWORD v10; // [rsp+40h] [rbp-68h] BYREF
  __int128 lpOutBuffer; // [rsp+48h] [rbp-60h] BYREF
  __int128 v12; // [rsp+58h] [rbp-50h]
  __int128 v13[3]; // [rsp+68h] [rbp-40h] BYREF

  if ( !*(_DWORD *)(a1 + 72) )
    return 0i64;
  v5 = *(void **)(a1 + 64);
  if ( !v5 )
    return 0i64;
  if ( !a2 )
    return 0i64;
  if ( !a3 )
    return 0i64;
  if ( !a4 )
    return 0i64;
  v6 = a2[1];
  lpOutBuffer = 0i64;
  v10 = 0;
  v12 = 0i64;
  v7 = *a2;
  v13[1] = v6;
  v13[0] = v7;
  v13[2] = *a3;
  if ( !DeviceIoControl(v5, 0x22E014u, v13, 0x30u, &lpOutBuffer, 0x20u, &v10, 0i64) || v10 < 0x20 )
    return 0i64;
  result = 1i64;
  v9 = v12;
  *a4 = lpOutBuffer;
  a4[1] = v9;
  return result;
}


// --- Function: sub_14000B690 ---
__int64 __fastcall sub_14000B690(__int64 a1)
{
  __int64 result; // rax

  result = a1;
  if ( *(_DWORD *)(a1 + 16) )
    return (*(__int64 (__fastcall **)(__int64, _QWORD, _QWORD, _QWORD))(a1 + 8))(4i64, 0i64, 0i64, 0i64);
  return result;
}


// --- Function: sub_14000B6B0 ---
__int64 __fastcall sub_14000B6B0(__int64 a1, __int64 a2, unsigned int a3)
{
  __int64 result; // rax

  result = a1;
  if ( *(_DWORD *)(a1 + 16) )
    return (*(__int64 (__fastcall **)(__int64, __int64, _QWORD))(a1 + 8))(3i64, a2, a3);
  return result;
}


// --- Function: sub_14000B6D0 ---
void __fastcall sub_14000B6D0(__int128 *a1)
{
  xmmword_140483090 = *a1;
  xmmword_1404830A0 = a1[1];
}


// --- Function: sub_14000B6F0 ---
BOOL __fastcall sub_14000B6F0(__int64 a1)
{
  BOOL result; // eax
  void *v3; // rcx

  if ( *(_DWORD *)(a1 + 16) )
  {
    (*(void (__fastcall **)(__int64, _QWORD, _QWORD, _QWORD))(a1 + 8))(5i64, 0i64, 0i64, 0i64);
    result = FreeLibrary(*(HMODULE *)a1);
    *(_QWORD *)a1 = 0i64;
    *(_DWORD *)(a1 + 16) = 0;
  }
  v3 = *(void **)(a1 + 64);
  if ( v3 )
  {
    result = CloseHandle(v3);
    *(_QWORD *)(a1 + 64) = 0i64;
    *(_DWORD *)(a1 + 72) = 0;
  }
  if ( hObject )
  {
    ReleaseMutex(hObject);
    result = CloseHandle(hObject);
    hObject = 0i64;
  }
  return result;
}


// --- Function: sub_14000B770 ---
__int64 __fastcall sub_14000B770(__int64 a1, float a2)
{
  float v4; // xmm1_4
  char v5; // al
  ULONGLONG TickCount64; // rax
  void *v7; // rcx
  DWORD BytesReturned; // [rsp+40h] [rbp-38h] BYREF
  __int64 InBuffer[2]; // [rsp+48h] [rbp-30h] BYREF
  __int128 OutBuffer; // [rsp+58h] [rbp-20h] BYREF

  if ( !*(_DWORD *)(a1 + 16) )
    return 1i64;
  v4 = *(float *)(a1 + 76) - a2;
  *(float *)(a1 + 76) = v4;
  if ( v4 > 0.0 )
    return *(unsigned int *)(a1 + 80);
  *(_DWORD *)(a1 + 76) = 1036831949;
  v5 = (*(__int64 (__fastcall **)(__int64, _QWORD, _QWORD, _QWORD))(a1 + 8))(1i64, 0i64, 0i64, 0i64);
  if ( (v5 & 1) != 0 )
  {
    *(_DWORD *)(a1 + 80) = 5;
    return 5i64;
  }
  else if ( (v5 & 2) != 0 )
  {
    *(_DWORD *)(a1 + 80) = 6;
    return 6i64;
  }
  else if ( (*(__int64 (__fastcall **)(__int64, _QWORD, _QWORD))(a1 + 8))(7i64, *(_QWORD *)(a1 + 24), 0i64) == *(_QWORD *)(a1 + 48) )
  {
    if ( *(_DWORD *)(a1 + 72)
      && *(_QWORD *)(a1 + 64)
      && (TickCount64 = GetTickCount64(),
          InBuffer[1] = 0i64,
          v7 = *(void **)(a1 + 64),
          InBuffer[0] = TickCount64 ^ 0xA5A5A5A5A5A5A5A5ui64,
          BytesReturned = 0,
          OutBuffer = 0i64,
          DeviceIoControl(v7, 0x22E008u, InBuffer, 0x10u, &OutBuffer, 0x10u, &BytesReturned, 0i64))
      && *((_QWORD *)&OutBuffer + 1) )
    {
      *(_DWORD *)(a1 + 80) = 0;
      return 0i64;
    }
    else
    {
      *(_DWORD *)(a1 + 80) = 7;
      return 7i64;
    }
  }
  else
  {
    *(_DWORD *)(a1 + 80) = 4;
    return 4i64;
  }
}


// --- Function: sub_14000B920 ---
__int64 __fastcall sub_14000B920(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  if ( *(_DWORD *)(a1 + 16) && a2 && a3 && a4 )
    return (*(__int64 (__fastcall **)(__int64))(a1 + 8))(10i64);
  else
    return 0i64;
}


// --- Function: BCryptOpenAlgorithmProvider ---
// attributes: thunk
NTSTATUS __stdcall BCryptOpenAlgorithmProvider(
        BCRYPT_ALG_HANDLE *phAlgorithm,
        LPCWSTR pszAlgId,
        LPCWSTR pszImplementation,
        ULONG dwFlags)
{
  return __imp_BCryptOpenAlgorithmProvider(phAlgorithm, pszAlgId, pszImplementation, dwFlags);
}


// --- Function: BCryptGetProperty ---
// attributes: thunk
NTSTATUS __stdcall BCryptGetProperty(
        BCRYPT_HANDLE hObject,
        LPCWSTR pszProperty,
        PUCHAR pbOutput,
        ULONG cbOutput,
        ULONG *pcbResult,
        ULONG dwFlags)
{
  return __imp_BCryptGetProperty(hObject, pszProperty, pbOutput, cbOutput, pcbResult, dwFlags);
}


// --- Function: BCryptSetProperty ---
// attributes: thunk
NTSTATUS __stdcall BCryptSetProperty(
        BCRYPT_HANDLE hObject,
        LPCWSTR pszProperty,
        PUCHAR pbInput,
        ULONG cbInput,
        ULONG dwFlags)
{
  return __imp_BCryptSetProperty(hObject, pszProperty, pbInput, cbInput, dwFlags);
}


// --- Function: BCryptCloseAlgorithmProvider ---
// attributes: thunk
NTSTATUS __stdcall BCryptCloseAlgorithmProvider(BCRYPT_ALG_HANDLE hAlgorithm, ULONG dwFlags)
{
  return __imp_BCryptCloseAlgorithmProvider(hAlgorithm, dwFlags);
}


// --- Function: BCryptGenerateSymmetricKey ---
// attributes: thunk
NTSTATUS __stdcall BCryptGenerateSymmetricKey(
        BCRYPT_ALG_HANDLE hAlgorithm,
        BCRYPT_KEY_HANDLE *phKey,
        PUCHAR pbKeyObject,
        ULONG cbKeyObject,
        PUCHAR pbSecret,
        ULONG cbSecret,
        ULONG dwFlags)
{
  return __imp_BCryptGenerateSymmetricKey(hAlgorithm, phKey, pbKeyObject, cbKeyObject, pbSecret, cbSecret, dwFlags);
}


// --- Function: BCryptEncrypt ---
// attributes: thunk
NTSTATUS __stdcall BCryptEncrypt(
        BCRYPT_KEY_HANDLE hKey,
        PUCHAR pbInput,
        ULONG cbInput,
        void *pPaddingInfo,
        PUCHAR pbIV,
        ULONG cbIV,
        PUCHAR pbOutput,
        ULONG cbOutput,
        ULONG *pcbResult,
        ULONG dwFlags)
{
  return __imp_BCryptEncrypt(hKey, pbInput, cbInput, pPaddingInfo, pbIV, cbIV, pbOutput, cbOutput, pcbResult, dwFlags);
}


// --- Function: BCryptDecrypt ---
// attributes: thunk
NTSTATUS __stdcall BCryptDecrypt(
        BCRYPT_KEY_HANDLE hKey,
        PUCHAR pbInput,
        ULONG cbInput,
        void *pPaddingInfo,
        PUCHAR pbIV,
        ULONG cbIV,
        PUCHAR pbOutput,
        ULONG cbOutput,
        ULONG *pcbResult,
        ULONG dwFlags)
{
  return __imp_BCryptDecrypt(hKey, pbInput, cbInput, pPaddingInfo, pbIV, cbIV, pbOutput, cbOutput, pcbResult, dwFlags);
}


// --- Function: BCryptImportKeyPair ---
// attributes: thunk
NTSTATUS __stdcall BCryptImportKeyPair(
        BCRYPT_ALG_HANDLE hAlgorithm,
        BCRYPT_KEY_HANDLE hImportKey,
        LPCWSTR pszBlobType,
        BCRYPT_KEY_HANDLE *phKey,
        PUCHAR pbInput,
        ULONG cbInput,
        ULONG dwFlags)
{
  return __imp_BCryptImportKeyPair(hAlgorithm, hImportKey, pszBlobType, phKey, pbInput, cbInput, dwFlags);
}


// --- Function: BCryptDestroyKey ---
// attributes: thunk
NTSTATUS __stdcall BCryptDestroyKey(BCRYPT_KEY_HANDLE hKey)
{
  return __imp_BCryptDestroyKey(hKey);
}


// --- Function: BCryptCreateHash ---
// attributes: thunk
NTSTATUS __stdcall BCryptCreateHash(
        BCRYPT_ALG_HANDLE hAlgorithm,
        BCRYPT_HASH_HANDLE *phHash,
        PUCHAR pbHashObject,
        ULONG cbHashObject,
        PUCHAR pbSecret,
        ULONG cbSecret,
        ULONG dwFlags)
{
  return __imp_BCryptCreateHash(hAlgorithm, phHash, pbHashObject, cbHashObject, pbSecret, cbSecret, dwFlags);
}


// --- Function: BCryptHashData ---
// attributes: thunk
NTSTATUS __stdcall BCryptHashData(BCRYPT_HASH_HANDLE hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags)
{
  return __imp_BCryptHashData(hHash, pbInput, cbInput, dwFlags);
}


// --- Function: BCryptFinishHash ---
// attributes: thunk
NTSTATUS __stdcall BCryptFinishHash(BCRYPT_HASH_HANDLE hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags)
{
  return __imp_BCryptFinishHash(hHash, pbOutput, cbOutput, dwFlags);
}


// --- Function: BCryptDestroyHash ---
// attributes: thunk
NTSTATUS __stdcall BCryptDestroyHash(BCRYPT_HASH_HANDLE hHash)
{
  return __imp_BCryptDestroyHash(hHash);
}


// --- Function: BCryptGenRandom ---
// attributes: thunk
NTSTATUS __stdcall BCryptGenRandom(BCRYPT_ALG_HANDLE hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags)
{
  return __imp_BCryptGenRandom(hAlgorithm, pbBuffer, cbBuffer, dwFlags);
}


// --- Function: sub_14000BA30 ---
__int64 __fastcall sub_14000BA30(__int64 a1)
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
  return sub_14000BA84(a1);
}


// --- Function: sub_14000BA84 ---
__int64 __fastcall sub_14000BA84(DWORD64 a1)
{
  DWORD64 retaddr; // [rsp+38h] [rbp+0h]
  DWORD64 v3; // [rsp+40h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(2u);
  capture_previous_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_1404830C0 = retaddr;
  ContextRecord.Rcx = v3;
  dword_1404830B0 = -1073740791;
  dword_1404830B4 = 1;
  dword_1404830C8 = 1;
  unk_1404830D0 = 2i64;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000BB6C ---
__int64 __fastcall sub_14000BB6C(unsigned int a1)
{
  DWORD64 retaddr; // [rsp+28h] [rbp+0h]
  unsigned int v3; // [rsp+30h] [rbp+8h] BYREF

  v3 = a1;
  if ( IsProcessorFeaturePresent(0x17u) )
    __fastfail(v3);
  capture_current_context(&ContextRecord);
  ContextRecord.Rip = retaddr;
  ContextRecord.Rsp = (DWORD64)&v3;
  qword_1404830C0 = retaddr;
  dword_1404830B0 = -1073740791;
  dword_1404830B4 = 1;
  dword_1404830C8 = 1;
  unk_1404830D0 = v3;
  return _raise_securityfailure((struct _EXCEPTION_POINTERS *)&ExceptionInfo);
}


// --- Function: sub_14000BF9C ---
char __fastcall sub_14000BF9C(int a1)
{
  if ( !a1 )
    byte_140483630 = 1;
  sub_14000C540();
  if ( !(unsigned __int8)((__int64 (*)(void))sub_14000C270)() )
    return 0;
  if ( !(unsigned __int8)((__int64 (*)(void))sub_14000C270)() )
  {
    sub_14000C270(0i64);
    return 0;
  }
  return 1;
}


// --- Function: sub_14000C1A0 ---
__int64 sub_14000C1A0()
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
  qword_140483040 = result;
  return result;
}


// --- Function: UserMathErrorFunction ---
__int64 __fastcall UserMathErrorFunction(struct _exception *a1)
{
  return 0i64;
}


// --- Function: sub_14000C260 ---
void sub_14000C260()
{
  InitializeSListHead(&stru_140483670);
}


// --- Function: sub_14000C270 ---
char sub_14000C270()
{
  return 1;
}


// --- Function: _guard_check_icall_nop ---
void guard_check_icall_nop()
{
  ;
}


// --- Function: sub_14000C2A0 ---
void *sub_14000C2A0()
{
  return &unk_1404836A0;
}


// --- Function: sub_14000C2A8 ---
void *sub_14000C2A8()
{
  return &unk_140483698;
}


// --- Function: sub_14000C2B0 ---
void sub_14000C2B0()
{
  dword_140483680 = 0;
}


// --- Function: sub_14000C2B8 ---
void __fastcall sub_14000C2B8(unsigned int a1)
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
  sub_14000C2B0();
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
    sub_14000C2B0();
}


// --- Function: j_UserMathErrorFunction ---
// attributes: thunk
__int64 __fastcall j_UserMathErrorFunction(struct _exception *a1)
{
  return UserMathErrorFunction(a1);
}


// --- Function: sub_14000C408 ---
bool sub_14000C408()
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


// --- Function: sub_14000C4C8 ---
void sub_14000C4C8()
{
  void (**i)(void); // rbx

  for ( i = qword_140481550; i < qword_140481550; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000C504 ---
void __fastcall sub_14000C504()
{
  void (**i)(void); // rbx

  for ( i = &qword_140481560; i < &qword_140481560; ++i )
  {
    if ( *i )
      (*i)();
  }
}


// --- Function: sub_14000C540 ---
__int64 sub_14000C540()
{
  int v5; // er11
  int v6; // er9
  int v7; // esi
  int v9; // er10
  int v14; // edi
  int v15; // eax
  unsigned __int64 v16; // rax
  __int64 v17; // rcx
  int v18; // er8
  int v23; // eax
  char v25; // [rsp+20h] [rbp+8h]

  _RAX = 0i64;
  __asm { cpuid }
  v5 = 0;
  v6 = _RBX;
  v7 = _RAX;
  _RAX = 1i64;
  v9 = _RCX ^ 0x6C65746E | _RDX ^ 0x49656E69;
  __asm { cpuid }
  v14 = _RCX;
  if ( !(v6 ^ 0x756E6547 | v9)
    && ((qword_140483068 = -1i64, v15 = _RAX & 0xFFF3FF0, qword_140483060 = 0x8000i64, v15 == 67264)
     || v15 == 132704
     || v15 == 132720
     || (v16 = (unsigned int)(v15 - 198224), (unsigned int)v16 <= 0x20) && (v17 = 0x100010001i64, _bittest64(&v17, v16))) )
  {
    v18 = dword_140483684 | 1;
    dword_140483684 |= 1u;
  }
  else
  {
    v18 = dword_140483684;
  }
  _RAX = 7i64;
  if ( v7 >= 7 )
  {
    __asm { cpuid }
    v5 = _RBX;
    if ( (_RBX & 0x200) != 0 )
      dword_140483684 = v18 | 2;
  }
  dword_140483058 = 1;
  dword_14048305C = 2;
  if ( (v14 & 0x100000) != 0 )
  {
    dword_140483058 = 2;
    dword_14048305C = 6;
    if ( (v14 & 0x8000000) != 0 && (v14 & 0x10000000) != 0 )
    {
      __asm { xgetbv }
      v25 = _RAX;
      if ( (_RAX & 6) == 6 )
      {
        v23 = dword_14048305C | 8;
        dword_140483058 = 3;
        dword_14048305C |= 8u;
        if ( (v5 & 0x20) != 0 )
        {
          dword_140483058 = 5;
          dword_14048305C = v23 | 0x20;
          if ( (v5 & 0xD0030000) == -805109760 && (v25 & 0xE0) == 0xE0 )
          {
            dword_14048305C |= 0x40u;
            dword_140483058 = 6;
          }
        }
      }
    }
  }
  return 0i64;
}


// --- Function: memcpy ---
// attributes: thunk
void *__cdecl memcpy(void *a1, const void *Src, size_t Size)
{
  return __imp_memcpy(a1, Src, Size);
}


// --- Function: memset ---
// attributes: thunk
void *__cdecl memset(void *a1, int Val, size_t Size)
{
  return __imp_memset(a1, Val, Size);
}


// --- Function: strstr ---
// attributes: thunk
char *__cdecl strstr(const char *Str, const char *SubStr)
{
  return __imp_strstr(Str, SubStr);
}


// --- Function: memcmp ---
// attributes: thunk
int __cdecl memcmp(const void *Buf1, const void *Buf2, size_t Size)
{
  return __imp_memcmp(Buf1, Buf2, Size);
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


// --- Function: __p___argc ---
// attributes: thunk
int *__cdecl _p___argc()
{
  return __p___argc();
}


// --- Function: __p___argv ---
// attributes: thunk
char ***__cdecl _p___argv()
{
  return __p___argv();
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


// --- Function: _get_initial_narrow_environment ---
// attributes: thunk
char **__cdecl get_initial_narrow_environment()
{
  return _get_initial_narrow_environment();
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


