// --- Function: sub_1800017B7 ---
void __fastcall sub_1800017B7(__int64 a1, __int16 _DX)
{
  char v2; // sf
  char v3; // pf
  _TBYTE *v4; // rax
  long double v5; // st2
  long double v6; // st7

  if ( v2 )
  {
    if ( !v3 )
    {
      __asm { insd }
      JUMPOUT(0x1800017BFi64);
    }
    JUMPOUT(0x180001828i64);
  }
  if ( v3 )
    v5 = v6;
  __FBSTP__(v4, v5);
  JUMPOUT(0x18000179Di64);
}


// --- Function: sub_1800020B0 ---
// positive sp value has been detected, the output may be wrong!
void __fastcall sub_1800020B0(__int64 a1, __int64 _RDX)
{
  int v2; // eax

  LOBYTE(_RDX) = *(_BYTE *)(_RDX + 94) + _RDX;
  __asm { insb }
  MEMORY[0xFC5DF53F6BB30642] = v2;
  JUMPOUT(0x180002147i64);
}


// --- Function: sub_180003F59 ---
// positive sp value has been detected, the output may be wrong!
void __fastcall sub_180003F59()
{
  unsigned int v0; // eax
  unsigned __int64 v1; // [rsp-8h] [rbp-8h]

  __writeeflags(v1);
  __outdword(0xAAu, v0);
  JUMPOUT(0x180003F5Ci64);
}


// --- Function: sub_180004040 ---
void __fastcall sub_180004040(__int64 a1, int _EDX)
{
  if ( !_SF )
  {
    __asm { rep sbb [rdi], edx }
    JUMPOUT(0x180004045i64);
  }
  JUMPOUT(0x180003FF0i64);
}


// --- Function: _2 ---
void __fastcall __noreturn 2(__int64 a1, unsigned __int16 a2)
{
  unsigned int v2; // eax

  __outdword(a2, v2);
  JUMPOUT(0x1E9FC9314i64);
}


// --- Function: sub_18000496E ---
__int64 sub_18000496E()
{
  return sub_180004970();
}


// --- Function: sub_180004970 ---
void __fastcall sub_180004970()
{
  int v0; // eax
  __int64 v1; // rbp
  _DWORD *v2; // rdi
  int v3; // esp

  *(_DWORD *)(v1 + 223227104) -= 1206405744;
  MEMORY[0x107761681] += v3;
  *v2 = v0;
  JUMPOUT(0x180004981i64);
}


// --- Function: sub_180ED1123 ---
void sub_180ED1123()
{
  JUMPOUT(0x180ED11AEi64);
}


// --- Function: sub_180ED11ED ---
__int64 __fastcall sub_180ED11ED()
{
  char v0; // ch
  int v1; // eax
  unsigned int v2; // eax

  v1 = 899844507;
  BYTE1(v1) = -119 - v0;
  v2 = v1 | 0x83CC4848;
  if ( v2 == -1942482673 )
    JUMPOUT(0x180ED128Fi64);
  if ( v2 == -1117750620 )
  {
    while ( 1 )
      ;
  }
  return sub_180ED12AD();
}


// --- Function: sub_180ED12AD ---
void sub_180ED12AD()
{
  JUMPOUT(0x180ED12AEi64);
}


// --- Function: sub_180ED14FA ---
void sub_180ED14FA()
{
  JUMPOUT(0x180ED1536i64);
}


// --- Function: sub_180ED1D5F ---
void sub_180ED1D5F()
{
  JUMPOUT(0x180ED1DD4i64);
}


// --- Function: sub_180ED336F ---
void sub_180ED336F()
{
  JUMPOUT(0x180ED3448i64);
}


// --- Function: sub_180ED374E ---
void sub_180ED374E()
{
  JUMPOUT(0x180ED37ADi64);
}


// --- Function: sub_180ED4D78 ---
__int64 __fastcall sub_180ED4D78(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  return sub_180ED4DFC(a1, a2, a3, a4);
}


// --- Function: sub_180ED4DFC ---
void sub_180ED4DFC()
{
  JUMPOUT(0x180ED4DFDi64);
}


// --- Function: sub_180ED594F ---
__int64 __fastcall sub_180ED594F(__int64 a1, __int64 a2, __int64 a3)
{
  return sub_180ED5A14(a1, 0xFFFFFFFFi64, a3);
}


// --- Function: sub_180ED5A14 ---
void sub_180ED5A14()
{
  JUMPOUT(0x180ED5A15i64);
}


// --- Function: sub_180ED5A5A ---
void sub_180ED5A5A()
{
  JUMPOUT(0x180ED5AF1i64);
}


// --- Function: sub_180ED5B44 ---
void sub_180ED5B44()
{
  JUMPOUT(0x180ED5BB2i64);
}


// --- Function: sub_180ED5F2B ---
void sub_180ED5F2B()
{
  JUMPOUT(0x180ED5F40i64);
}


// --- Function: sub_180ED66C6 ---
void sub_180ED66C6()
{
  JUMPOUT(0x180ED6705i64);
}


// --- Function: sub_180ED7076 ---
__int64 sub_180ED7076()
{
  return sub_180ED70A6();
}


// --- Function: sub_180ED70A6 ---
void sub_180ED70A6()
{
  JUMPOUT(0x180ED70AEi64);
}


// --- Function: sub_180ED7A3B ---
void sub_180ED7A3B()
{
  sub_180ED7B0C();
}


// --- Function: sub_180ED7B0C ---
void __noreturn sub_180ED7B0C()
{
  while ( 1 )
    ;
}


// --- Function: sub_180ED86B2 ---
void sub_180ED86B2()
{
  JUMPOUT(0x180ED8707i64);
}


// --- Function: sub_180ED8993 ---
void __fastcall sub_180ED8993(__int64 a1, unsigned __int16 a2)
{
  unsigned __int32 v2; // eax

  *(_DWORD *)(a1 + 680201544) ^= a1;
  v2 = __indword(a2);
  if ( v2 != -344158322 )
    JUMPOUT(0x180ED8A28i64);
  JUMPOUT(0x180ED8A2Ci64);
}


// --- Function: sub_180ED8AA3 ---
void sub_180ED8AA3()
{
  JUMPOUT(0x180ED8AFEi64);
}


// --- Function: sub_180ED9559 ---
void sub_180ED9559()
{
  JUMPOUT(0x180ED958Di64);
}


// --- Function: sub_180ED9816 ---
void sub_180ED9816()
{
  JUMPOUT(0x180ED985Ci64);
}


// --- Function: sub_180ED9913 ---
void sub_180ED9913()
{
  JUMPOUT(0x180ED999Bi64);
}


// --- Function: sub_180ED99F2 ---
void sub_180ED99F2()
{
  JUMPOUT(0x180ED9AA5i64);
}


// --- Function: sub_180EDA650 ---
__int64 sub_180EDA650()
{
  return sub_180EDA693();
}


// --- Function: sub_180EDA693 ---
void sub_180EDA693()
{
  JUMPOUT(0x180EDA694i64);
}


// --- Function: sub_180EDAE00 ---
void sub_180EDAE00()
{
  JUMPOUT(0x180EDAE93i64);
}


// --- Function: sub_180EDB3DC ---
void sub_180EDB3DC()
{
  JUMPOUT(0x180EDB40Ai64);
}


// --- Function: sub_180EDBA9E ---
void __fastcall __noreturn sub_180EDBA9E(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  sub_180EDBB46(a1, a2, a3, a4);
}


// --- Function: sub_180EDBB46 ---
void __fastcall __noreturn sub_180EDBB46()
{
  int v0; // eax
  __int64 v1; // r10
  __int64 v2; // r11
  __int64 savedregs; // [rsp+7Ch] [rbp+0h]
  __int64 savedregsa; // [rsp+7Ch] [rbp+0h]

  if ( v0 != 167766532 )
    savedregs = v1;
  if ( v0 != -1152726166 )
    savedregsa = v2;
  while ( 1 )
    ;
}


// --- Function: sub_180EDBCA4 ---
void sub_180EDBCA4()
{
  JUMPOUT(0x180EDBD7Ci64);
}


// --- Function: sub_180EDBDB5 ---
void sub_180EDBDB5()
{
  _RBX = 0i64;
  __asm { rcr     byte ptr [rbx+55h], 48h }
  JUMPOUT(0x180EDBE88i64);
}


// --- Function: sub_180EDBE8A ---
// positive sp value has been detected, the output may be wrong!
void __noreturn sub_180EDBE8A()
{
  while ( 1 )
    ;
}


// --- Function: sub_180EDBE9B ---
void __fastcall sub_180EDBE9B(__int64 a1)
{
  sub_180EDBF48(a1);
}


// --- Function: sub_180EDBF48 ---
void __fastcall __noreturn sub_180EDBF48()
{
  int v0; // eax
  __int64 v1; // r15
  __int64 savedregs; // [rsp+60h] [rbp+0h]

  if ( v0 != 1719087594 )
    savedregs = v1;
  while ( 1 )
    ;
}


// --- Function: sub_180EDC45B ---
void sub_180EDC45B()
{
  JUMPOUT(0x180EDC472i64);
}


// --- Function: sub_180EDC54D ---
// bad sp value at call has been detected, the output may be wrong!
__int64 __fastcall sub_180EDC54D(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11,
        __int64 a12,
        __int64 a13,
        __int64 a14,
        __int64 a15,
        __int64 a16,
        __int64 a17,
        __int64 a18,
        __int64 a19,
        __int64 a20,
        __int64 a21,
        __int64 a22,
        __int64 a23,
        __int64 a24,
        __int64 a25,
        __int64 a26,
        __int64 a27,
        __int64 a28,
        __int64 a29,
        __int64 a30,
        __int64 a31,
        __int64 a32,
        __int64 a33,
        __int64 a34,
        __int64 a35,
        __int64 a36,
        __int64 a37,
        __int64 a38,
        __int64 a39,
        __int64 a40,
        __int64 a41,
        __int64 a42,
        __int64 a43,
        __int64 a44,
        __int64 a45,
        __int64 a46,
        __int64 a47,
        __int64 a48,
        __int64 a49,
        __int64 a50,
        __int64 a51,
        __int64 a52,
        __int64 a53,
        __int64 a54,
        __int64 a55,
        __int64 a56,
        __int64 a57,
        __int64 a58,
        __int64 a59,
        __int64 a60,
        __int64 a61,
        __int64 a62,
        __int64 a63)
{
  return sub_180EDC597();
}


// --- Function: sub_180EDC597 ---
void sub_180EDC597()
{
  JUMPOUT(0x180EDC59Fi64);
}


// --- Function: sub_180EDC86A ---
void __noreturn sub_180EDC86A()
{
  while ( 1 )
    ;
}


// --- Function: sub_180EDC974 ---
void sub_180EDC974()
{
  JUMPOUT(0x180EDC9C7i64);
}


// --- Function: sub_180EECAF9 ---
__int64 sub_180EECAF9()
{
  return 1i64;
}


// --- Function: sub_180EECB45 ---
__int64 sub_180EECB45()
{
  return 1i64;
}


// --- Function: sub_180EECB7B ---
__int64 sub_180EECB7B()
{
  return 1i64;
}


// --- Function: sub_180EECBCA ---
__int64 sub_180EECBCA()
{
  return 1i64;
}


// --- Function: sub_180EECC03 ---
__int64 sub_180EECC03()
{
  return 1i64;
}


// --- Function: sub_180EECC51 ---
__int64 sub_180EECC51()
{
  return sub_180EECC63(0x820F727807BC3704ui64);
}


// --- Function: sub_180EECC63 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EECC63()
{
  return 1i64;
}


// --- Function: sub_180EECC9E ---
__int64 sub_180EECC9E()
{
  return 1i64;
}


// --- Function: sub_180EECCE7 ---
__int64 sub_180EECCE7()
{
  return 1i64;
}


// --- Function: sub_180EECD22 ---
__int64 sub_180EECD22()
{
  return 1i64;
}


// --- Function: sub_180EECD5E ---
__int64 sub_180EECD5E()
{
  MEMORY[0x10ADB15E3] -= 52;
  return 1i64;
}


// --- Function: sub_180EECDAF ---
__int64 sub_180EECDAF()
{
  MEMORY[0x10ADB161C] += 70;
  return 1i64;
}


// --- Function: sub_180EECDE8 ---
__int64 sub_180EECDE8()
{
  return 1i64;
}


// --- Function: sub_180EECE32 ---
__int64 sub_180EECE32()
{
  return 1i64;
}


// --- Function: sub_180EECE7C ---
__int64 sub_180EECE7C()
{
  return 1i64;
}


// --- Function: sub_180EECECC ---
__int64 sub_180EECECC()
{
  return 1i64;
}


// --- Function: sub_180EECF18 ---
__int64 sub_180EECF18()
{
  return 1i64;
}


// --- Function: sub_180EECF4C ---
__int64 sub_180EECF4C()
{
  return sub_180EECF5E(0x1B6066860D0F5032i64);
}


// --- Function: sub_180EECF5E ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EECF5E()
{
  return 1i64;
}


// --- Function: sub_180EECF9E ---
__int64 sub_180EECF9E()
{
  return 1i64;
}


// --- Function: sub_180EECFD2 ---
__int64 sub_180EECFD2()
{
  return 1i64;
}


// --- Function: sub_180EED014 ---
__int64 sub_180EED014()
{
  return 1i64;
}


// --- Function: sub_180EED060 ---
__int64 sub_180EED060()
{
  return 1i64;
}


// --- Function: sub_180EED09C ---
__int64 sub_180EED09C()
{
  return 1i64;
}


// --- Function: sub_180EED0E8 ---
__int64 sub_180EED0E8()
{
  return 1i64;
}


// --- Function: sub_180EED11F ---
__int64 sub_180EED11F()
{
  return 1i64;
}


// --- Function: sub_180EED166 ---
__int64 sub_180EED166()
{
  return 1i64;
}


// --- Function: sub_180EED1B5 ---
__int64 sub_180EED1B5()
{
  return 1i64;
}


// --- Function: sub_180EED203 ---
__int64 sub_180EED203()
{
  return 1i64;
}


// --- Function: sub_180EED236 ---
__int64 sub_180EED236()
{
  return 1i64;
}


// --- Function: sub_180EED280 ---
void __fastcall sub_180EED280(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11,
        __int64 a12,
        __int64 a13,
        __int64 a14,
        __int64 a15,
        __int64 a16,
        __int64 a17,
        __int64 a18,
        __int64 a19,
        __int64 a20,
        __int64 a21,
        __int64 a22,
        __int64 a23,
        __int64 a24,
        __int64 a25,
        __int64 a26,
        __int64 a27,
        __int64 a28,
        __int64 a29,
        __int64 a30,
        __int64 a31,
        __int64 a32,
        __int64 a33,
        __int64 a34,
        __int64 a35,
        __int64 a36,
        __int64 a37,
        __int64 a38,
        __int64 a39,
        __int64 a40,
        __int64 a41,
        __int64 a42,
        __int64 a43,
        __int64 a44,
        __int64 a45,
        __int64 a46,
        __int64 a47,
        __int64 a48,
        __int64 a49,
        __int64 a50,
        __int64 a51,
        __int64 a52,
        __int64 a53,
        __int64 a54,
        __int64 a55,
        __int64 a56,
        __int64 a57,
        __int64 a58,
        __int64 a59,
        __int64 a60,
        __int64 a61,
        __int64 a62,
        __int64 a63)
{
  ;
}


// --- Function: sub_180EED2C9 ---
__int64 sub_180EED2C9()
{
  return 1i64;
}


// --- Function: sub_180EED316 ---
__int64 sub_180EED316()
{
  return 1i64;
}


// --- Function: sub_180EED355 ---
__int64 __fastcall sub_180EED355()
{
  __int64 v0; // rax

  *(_BYTE *)(v0 - 117) = __ROR1__(*(_BYTE *)(v0 - 117), 72);
  return 1i64;
}


// --- Function: sub_180EED423 ---
__int64 __fastcall sub_180EED423(__int64 a1, __int64 a2, __int64 a3)
{
  return sub_180EED445(0x57C81B0A4C319976i64, a2, a3);
}


// --- Function: sub_180EED445 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EED445()
{
  return 1i64;
}


// --- Function: sub_180EED474 ---
__int64 sub_180EED474()
{
  return 1i64;
}


// --- Function: sub_180EED4B1 ---
__int64 sub_180EED4B1()
{
  return 1i64;
}


// --- Function: sub_180EED505 ---
__int64 sub_180EED505()
{
  return 1i64;
}


// --- Function: sub_180EED54E ---
__int64 sub_180EED54E()
{
  return sub_180EED57A(0x8A966092CFD9AB7Eui64);
}


// --- Function: sub_180EED57A ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EED57A()
{
  return 1i64;
}


// --- Function: sub_180EED59C ---
__int64 sub_180EED59C()
{
  return 1i64;
}


// --- Function: sub_180EED5CF ---
__int64 sub_180EED5CF()
{
  return 1i64;
}


// --- Function: sub_180EED61B ---
__int64 sub_180EED61B()
{
  return 1i64;
}


// --- Function: sub_180EED69A ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EED69A()
{
  __indword(0);
  __inbyte(0);
  return 1i64;
}


// --- Function: sub_180EED6E6 ---
__int64 sub_180EED6E6()
{
  return 1i64;
}


// --- Function: sub_180EED727 ---
__int64 sub_180EED727()
{
  return 1i64;
}


// --- Function: sub_180EED762 ---
__int64 sub_180EED762()
{
  return 1i64;
}


// --- Function: sub_180EED7AB ---
__int64 sub_180EED7AB()
{
  return 1i64;
}


// --- Function: sub_180EED7F8 ---
int __fastcall sub_180EED7F8()
{
  int result; // eax

  return (__int16)result;
}


// --- Function: sub_180EED845 ---
void sub_180EED845()
{
  ;
}


// --- Function: sub_180EED887 ---
__int64 sub_180EED887()
{
  return 1i64;
}


// --- Function: sub_180EED8D7 ---
__int64 sub_180EED8D7()
{
  return 1i64;
}


// --- Function: sub_180EED910 ---
__int64 sub_180EED910()
{
  return 1i64;
}


// --- Function: sub_180EED94E ---
__int64 sub_180EED94E()
{
  return 1i64;
}


// --- Function: sub_180EED993 ---
__int64 sub_180EED993()
{
  return 1i64;
}


// --- Function: sub_180EED9D2 ---
__int64 sub_180EED9D2()
{
  return 1i64;
}


// --- Function: sub_180EEDA0D ---
__int64 sub_180EEDA0D()
{
  return 1i64;
}


// --- Function: sub_180EEDA62 ---
__int64 sub_180EEDA62()
{
  return 1i64;
}


// --- Function: sub_180EEDAAB ---
__int64 sub_180EEDAAB()
{
  return 1i64;
}


// --- Function: sub_180EEDAF3 ---
__int64 sub_180EEDAF3()
{
  return 1i64;
}


// --- Function: sub_180EEDB2D ---
void __fastcall sub_180EEDB2D()
{
  __int64 v0; // rax

  *(_BYTE *)(v0 + 72) = __ROR1__(*(_BYTE *)(v0 + 72), 193);
  __indword(0x8Bu);
  JUMPOUT(0x180EEDB5Ci64);
}


// --- Function: sub_180EEDB78 ---
__int64 sub_180EEDB78()
{
  return 1i64;
}


// --- Function: sub_180EEDBBE ---
__int64 sub_180EEDBBE()
{
  return 1i64;
}


// --- Function: sub_180EEDC09 ---
__int64 sub_180EEDC09()
{
  return 1i64;
}


// --- Function: sub_180EEDC5E ---
__int64 sub_180EEDC5E()
{
  return 1i64;
}


// --- Function: sub_180EEDC9D ---
__int64 sub_180EEDC9D()
{
  return 1i64;
}


// --- Function: sub_180EEDCE5 ---
__int64 sub_180EEDCE5()
{
  return 1i64;
}


// --- Function: sub_180EEDD24 ---
__int64 sub_180EEDD24()
{
  return 1i64;
}


// --- Function: sub_180EEDD71 ---
__int64 sub_180EEDD71()
{
  return 1i64;
}


// --- Function: sub_180EEDDA8 ---
__int64 sub_180EEDDA8()
{
  return 1i64;
}


// --- Function: sub_180EEDDDB ---
__int64 sub_180EEDDDB()
{
  return 1i64;
}


// --- Function: sub_180EEDE0F ---
__int64 sub_180EEDE0F()
{
  return 1i64;
}


// --- Function: sub_180EEDE61 ---
__int64 sub_180EEDE61()
{
  return 1i64;
}


// --- Function: sub_180EEDF17 ---
__int64 sub_180EEDF17()
{
  return 1i64;
}


// --- Function: sub_180EEDF6D ---
__int64 sub_180EEDF6D()
{
  return 1i64;
}


// --- Function: sub_180EEDFA8 ---
__int64 sub_180EEDFA8()
{
  return 1i64;
}


// --- Function: sub_180EEDFE1 ---
__int64 sub_180EEDFE1()
{
  return 1i64;
}


// --- Function: sub_180EEE01F ---
__int64 sub_180EEE01F()
{
  return 1i64;
}


// --- Function: sub_180EEE05E ---
__int64 sub_180EEE05E()
{
  return 1i64;
}


// --- Function: sub_180EEE09C ---
__int64 sub_180EEE09C()
{
  return 1i64;
}


// --- Function: sub_180EEE0EF ---
__int64 sub_180EEE0EF()
{
  return 1i64;
}


// --- Function: sub_180EEE138 ---
__int64 sub_180EEE138()
{
  return 1i64;
}


// --- Function: sub_180EEE1B2 ---
__int64 sub_180EEE1B2()
{
  return 1i64;
}


// --- Function: sub_180EEE203 ---
__int64 sub_180EEE203()
{
  return 1i64;
}


// --- Function: sub_180EEE29A ---
__int64 sub_180EEE29A()
{
  return 1i64;
}


// --- Function: sub_180EEE2CC ---
__int64 sub_180EEE2CC()
{
  return 1i64;
}


// --- Function: sub_180EEE305 ---
__int64 sub_180EEE305()
{
  return 1i64;
}


// --- Function: sub_180EEE341 ---
__int64 sub_180EEE341()
{
  __indword(0x89u);
  return 1i64;
}


// --- Function: sub_180EEE3BE ---
__int64 sub_180EEE3BE()
{
  return 1i64;
}


// --- Function: sub_180EEE40E ---
__int64 sub_180EEE40E()
{
  return 1i64;
}


// --- Function: sub_180EEE45A ---
__int64 sub_180EEE45A()
{
  return sub_180EEE471(0x1A4C25AC37A295F8i64);
}


// --- Function: sub_180EEE471 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEE471()
{
  return 1i64;
}


// --- Function: sub_180EEE499 ---
__int64 sub_180EEE499()
{
  return sub_180EEE4AB(0x88853C2676A5F5D2ui64);
}


// --- Function: sub_180EEE4AB ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEE4AB()
{
  return 1i64;
}


// --- Function: sub_180EEE4D7 ---
__int64 sub_180EEE4D7()
{
  return 1i64;
}


// --- Function: sub_180EEE511 ---
__int64 sub_180EEE511()
{
  return 1i64;
}


// --- Function: sub_180EEE55A ---
__int64 sub_180EEE55A()
{
  return 1i64;
}


// --- Function: sub_180EEE59E ---
__int64 sub_180EEE59E()
{
  return 1i64;
}


// --- Function: sub_180EEE5EC ---
__int64 sub_180EEE5EC()
{
  return 1i64;
}


// --- Function: sub_180EEE62F ---
__int64 __fastcall sub_180EEE62F(__int64 a1, unsigned __int16 a2)
{
  __int64 v2; // rax

  LOBYTE(v2) = __inbyte(a2);
  *(_DWORD *)(v2 + 93) = *(_DWORD *)(v2 + 93);
  MEMORY[0x41] -= 82;
  return 1i64;
}


// --- Function: sub_180EEE676 ---
__int64 sub_180EEE676()
{
  return 1i64;
}


// --- Function: sub_180EEE6BC ---
__int64 sub_180EEE6BC()
{
  return 1i64;
}


// --- Function: sub_180EEE6FA ---
__int64 __fastcall sub_180EEE6FA()
{
  __int64 v0; // rax

  *(_DWORD *)(v0 + 72) |= 0xFFFFFFC1;
  return 1i64;
}


// --- Function: sub_180EEE74A ---
__int64 sub_180EEE74A()
{
  return 1i64;
}


// --- Function: sub_180EEE78D ---
__int64 sub_180EEE78D()
{
  return 1i64;
}


// --- Function: sub_180EEE7DB ---
__int64 sub_180EEE7DB()
{
  return 1i64;
}


// --- Function: sub_180EEE81F ---
__int64 sub_180EEE81F()
{
  return 1i64;
}


// --- Function: sub_180EEE858 ---
__int64 sub_180EEE858()
{
  return 1i64;
}


// --- Function: sub_180EEE88C ---
__int64 sub_180EEE88C()
{
  return 1i64;
}


// --- Function: sub_180EEE8C2 ---
__int64 sub_180EEE8C2()
{
  return 1i64;
}


// --- Function: sub_180EEE8F8 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEE8F8()
{
  MEMORY[0xC24800CC] += 28;
  return 1i64;
}


// --- Function: sub_180EEE94B ---
__int64 sub_180EEE94B()
{
  return 1i64;
}


// --- Function: sub_180EEE985 ---
__int64 sub_180EEE985()
{
  return 1i64;
}


// --- Function: sub_180EEE9C2 ---
__int64 sub_180EEE9C2()
{
  return 1i64;
}


// --- Function: sub_180EEE9FB ---
__int64 sub_180EEE9FB()
{
  return 1i64;
}


// --- Function: sub_180EEEA4D ---
__int64 sub_180EEEA4D()
{
  return 1i64;
}


// --- Function: sub_180EEEA94 ---
__int64 __fastcall sub_180EEEA94(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  return sub_180EEEAC3(0xD925D35C288ECCA8ui64, a2, a3, a4);
}


// --- Function: sub_180EEEAC3 ---
__int64 sub_180EEEAC3()
{
  return sub_180EEEAD0();
}


// --- Function: sub_180EEEAD0 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEEAD0()
{
  return 1i64;
}


// --- Function: sub_180EEEAE8 ---
__int64 sub_180EEEAE8()
{
  return 1i64;
}


// --- Function: sub_180EEEB3A ---
__int64 __fastcall sub_180EEEB3A(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  return sub_180EEEB75(0x80C395A0B79E76ACui64, a2, a3, a4);
}


// --- Function: sub_180EEEB75 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEEB75()
{
  return 1i64;
}


// --- Function: sub_180EEEB8D ---
__int64 __fastcall sub_180EEEB8D(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  return sub_180EEEBB0(0x457A9EBA454BD526i64, a2, a3, a4);
}


// --- Function: sub_180EEEBB0 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEEBB0()
{
  return 1i64;
}


// --- Function: sub_180EEEBDF ---
__int64 sub_180EEEBDF()
{
  return sub_180EEEBF1(0x57CB2224C92AA5F0i64);
}


// --- Function: sub_180EEEBF1 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEEBF1()
{
  return 1i64;
}


// --- Function: sub_180EEEC17 ---
__int64 sub_180EEEC17()
{
  return 1i64;
}


// --- Function: sub_180EEEC69 ---
__int64 sub_180EEEC69()
{
  return 1i64;
}


// --- Function: sub_180EEECB5 ---
__int64 sub_180EEECB5()
{
  return 1i64;
}


// --- Function: sub_180EEED07 ---
__int64 sub_180EEED07()
{
  return sub_180EEED19(0x3832AEC52E12738i64);
}


// --- Function: sub_180EEED19 ---
// positive sp value has been detected, the output may be wrong!
__int64 sub_180EEED19()
{
  return 1i64;
}


// --- Function: sub_180EEED3F ---
__int64 sub_180EEED3F()
{
  return 1i64;
}


// --- Function: sub_180EEED78 ---
__int64 sub_180EEED78()
{
  return 1i64;
}


// --- Function: sub_180EEEDB6 ---
__int64 sub_180EEEDB6()
{
  return 1i64;
}


// --- Function: sub_180EEEDEF ---
__int64 sub_180EEEDEF()
{
  return 1i64;
}


// --- Function: sub_180EEEE27 ---
__int64 sub_180EEEE27()
{
  return 1i64;
}


// --- Function: sub_180EEEE76 ---
__int64 sub_180EEEE76()
{
  return 1i64;
}


// --- Function: sub_180EEEECA ---
__int64 sub_180EEEECA()
{
  return 1i64;
}


// --- Function: sub_180EEEF44 ---
__int64 sub_180EEEF44()
{
  return 1i64;
}


// --- Function: sub_180EEEF7A ---
__int64 sub_180EEEF7A()
{
  return 1i64;
}


// --- Function: sub_180EEEFB8 ---
__int64 sub_180EEEFB8()
{
  return 1i64;
}


// --- Function: sub_180EEF002 ---
__int64 sub_180EEF002()
{
  return 1i64;
}


// --- Function: sub_180EEF03C ---
__int64 sub_180EEF03C()
{
  return 1i64;
}


// --- Function: sub_180EEF07E ---
__int64 __fastcall sub_180EEF07E(__int64 a1, __int64 a2, __int64 a3, __int64 a4)
{
  unsigned int *v4; // rax

  (*(void (__fastcall **)(unsigned __int64, __int64, _QWORD, __int64))(*v4 + 0x48535841i64))(
    0xFF670508211B0D94ui64,
    a2,
    0i64,
    a4);
  return 1i64;
}


// --- Function: sub_180EEF0C2 ---
__int64 sub_180EEF0C2()
{
  return 1i64;
}


// --- Function: sub_180EEF111 ---
__int64 sub_180EEF111()
{
  return 1i64;
}


// --- Function: sub_180EEF148 ---
__int64 sub_180EEF148()
{
  return 1i64;
}


// --- Function: sub_180EEF182 ---
__int64 sub_180EEF182()
{
  return 1i64;
}


// --- Function: sub_180EEF1C3 ---
__int64 sub_180EEF1C3()
{
  MEMORY[0x5214BFEA93F016B1] += 102;
  return 1i64;
}


// --- Function: sub_180EEF1FC ---
__int64 sub_180EEF1FC()
{
  return 1i64;
}


// --- Function: sub_180EEF24F ---
__int64 sub_180EEF24F()
{
  return 1i64;
}


// --- Function: sub_180F0F2DE ---
void sub_180F0F2DE()
{
  ;
}


// --- Function: sub_180F0F346 ---
__int64 __fastcall sub_180F0F346()
{
  __int64 result; // rax

  __asm { rcr     byte ptr [rbp+0Dh], 1 }
  *(_BYTE *)(result + 76) = __ROR1__(*(_BYTE *)(result + 76), 131);
  return result;
}


// --- Function: sub_180F0F3DE ---
__int64 __fastcall sub_180F0F3DE()
{
  __int64 result; // rax

  __asm { rcr     byte ptr [rbp+0Dh], 1 }
  *(_BYTE *)(result + 76) = __ROR1__(*(_BYTE *)(result + 76), 131);
  return result;
}


// --- Function: sub_180F0F452 ---
void sub_180F0F452()
{
  ;
}


// --- Function: sub_180F0F4E1 ---
void sub_180F0F4E1()
{
  ;
}


// --- Function: sub_180F0F57B ---
void sub_180F0F57B()
{
  ;
}


// --- Function: sub_180F0F5F1 ---
void sub_180F0F5F1()
{
  ;
}


// --- Function: sub_180F0F67B ---
void sub_180F0F67B()
{
  ;
}


// --- Function: sub_180F0F6F2 ---
void sub_180F0F6F2()
{
  ;
}


// --- Function: sub_180F0F77F ---
void sub_180F0F77F()
{
  ;
}


// --- Function: sub_180F0F7FA ---
void sub_180F0F7FA()
{
  ;
}


// --- Function: sub_180F0F872 ---
void sub_180F0F872()
{
  ;
}


// --- Function: sub_180F0F8D9 ---
void sub_180F0F8D9()
{
  ;
}


// --- Function: sub_180F0F960 ---
void sub_180F0F960()
{
  ;
}


// --- Function: sub_180F0F9C9 ---
void sub_180F0F9C9()
{
  ;
}


// --- Function: sub_180F0FA7B ---
void sub_180F0FA7B()
{
  ;
}


// --- Function: sub_180F0FB45 ---
void sub_180F0FB45()
{
  ;
}


// --- Function: sub_180F0FBA9 ---
void sub_180F0FBA9()
{
  ;
}


// --- Function: sub_180F0FC30 ---
void sub_180F0FC30()
{
  ;
}


// --- Function: sub_180F0FCA5 ---
void sub_180F0FCA5()
{
  ;
}


// --- Function: sub_180F0FD3B ---
void sub_180F0FD3B()
{
  ;
}


// --- Function: sub_180F0FDD0 ---
void sub_180F0FDD0()
{
  ;
}


// --- Function: sub_180F0FE49 ---
void sub_180F0FE49()
{
  ;
}


// --- Function: sub_180F0FED4 ---
void sub_180F0FED4()
{
  ;
}


// --- Function: sub_180F0FF4D ---
__int64 __fastcall sub_180F0FF4D()
{
  int v0; // eax
  char v1; // ch

  BYTE1(v0) -= v1;
  return v0 | 0x83CC4848;
}


// --- Function: sub_180F0FFD8 ---
__int64 __fastcall sub_180F0FFD8()
{
  int v0; // eax
  char v1; // ch

  BYTE1(v0) -= v1;
  return v0 | 0x83CC4848;
}


// --- Function: sub_180F10059 ---
void sub_180F10059()
{
  ;
}


// --- Function: sub_180F100D8 ---
__int64 sub_180F100D8()
{
  return sub_180F10129();
}


// --- Function: sub_180F10129 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F10129()
{
  ;
}


// --- Function: sub_180F1013C ---
void sub_180F1013C()
{
  ;
}


// --- Function: sub_180F101C1 ---
void sub_180F101C1()
{
  ;
}


// --- Function: sub_180F1022D ---
void sub_180F1022D()
{
  ;
}


// --- Function: sub_180F102DE ---
void sub_180F102DE()
{
  ;
}


// --- Function: sub_180F1039E ---
void sub_180F1039E()
{
  ;
}


// --- Function: sub_180F10403 ---
void __fastcall sub_180F10403(char a1)
{
  MEMORY[0x10ADD4CD3] += a1;
}


// --- Function: sub_180F10493 ---
void __fastcall sub_180F10493(char a1)
{
  MEMORY[0x10ADD4D43] += a1;
}


// --- Function: sub_180F10503 ---
void __fastcall sub_180F10503(char a1)
{
  MEMORY[0x10ADD4DD4] += a1;
}


// --- Function: sub_180F10594 ---
void sub_180F10594()
{
  ;
}


// --- Function: sub_180F1062D ---
void sub_180F1062D()
{
  ;
}


// --- Function: sub_180F106A3 ---
void sub_180F106A3()
{
  ;
}


// --- Function: sub_180F10735 ---
void sub_180F10735()
{
  ;
}


// --- Function: sub_180F107B0 ---
void sub_180F107B0()
{
  ;
}


// --- Function: sub_180F1083C ---
void sub_180F1083C()
{
  ;
}


// --- Function: sub_180F108B9 ---
void sub_180F108B9()
{
  ;
}


// --- Function: sub_180F10931 ---
void sub_180F10931()
{
  ;
}


// --- Function: sub_180F10996 ---
void sub_180F10996()
{
  ;
}


// --- Function: sub_180F10A23 ---
void sub_180F10A23()
{
  ;
}


// --- Function: sub_180F10A8B ---
void sub_180F10A8B()
{
  ;
}


// --- Function: sub_180F10B3C ---
void __fastcall sub_180F10B3C(_DWORD *a1)
{
  *a1 ^= 0xFFFFFF89;
  --*(a1 - 520101294);
}


// --- Function: sub_180F10BFF ---
void sub_180F10BFF()
{
  ;
}


// --- Function: sub_180F10C66 ---
void sub_180F10C66()
{
  ;
}


// --- Function: sub_180F10CEF ---
void sub_180F10CEF()
{
  ;
}


// --- Function: sub_180F10D5D ---
void sub_180F10D5D()
{
  ;
}


// --- Function: sub_180F10DEB ---
void sub_180F10DEB()
{
  ;
}


// --- Function: sub_180F10E84 ---
void sub_180F10E84()
{
  ;
}


// --- Function: sub_180F10EF8 ---
__int64 sub_180F10EF8()
{
  return sub_180F10F6E();
}


// --- Function: sub_180F10F6E ---
// positive sp value has been detected, the output may be wrong!
void sub_180F10F6E()
{
  ;
}


// --- Function: sub_180F10F81 ---
__int64 sub_180F10F81()
{
  return sub_180F10FE8();
}


// --- Function: sub_180F10FE8 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F10FE8()
{
  ;
}


// --- Function: sub_180F10FFB ---
void sub_180F10FFB()
{
  ;
}


// --- Function: sub_180F1108A ---
void sub_180F1108A()
{
  ;
}


// --- Function: sub_180F11105 ---
void sub_180F11105()
{
  ;
}


// --- Function: sub_180F1117A ---
void sub_180F1117A()
{
  ;
}


// --- Function: sub_180F111E7 ---
void sub_180F111E7()
{
  ;
}


// --- Function: sub_180F11271 ---
void sub_180F11271()
{
  __debugbreak();
  __asm { retn }
}


// --- Function: sub_180F112DA ---
void sub_180F112DA()
{
  ;
}


// --- Function: sub_180F1138B ---
void sub_180F1138B()
{
  ;
}


// --- Function: sub_180F11451 ---
void sub_180F11451()
{
  ;
}


// --- Function: sub_180F114B7 ---
void sub_180F114B7()
{
  ;
}


// --- Function: sub_180F11539 ---
void sub_180F11539()
{
  ;
}


// --- Function: sub_180F115A3 ---
void sub_180F115A3()
{
  ;
}


// --- Function: sub_180F11631 ---
void sub_180F11631()
{
  ;
}


// --- Function: sub_180F116CA ---
void sub_180F116CA()
{
  ;
}


// --- Function: sub_180F1173E ---
__int64 sub_180F1173E()
{
  return sub_180F117B6();
}


// --- Function: sub_180F117B6 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F117B6()
{
  ;
}


// --- Function: sub_180F117C9 ---
void sub_180F117C9()
{
  ;
}


// --- Function: sub_180F11840 ---
void sub_180F11840()
{
  ;
}


// --- Function: sub_180F118CB ---
void sub_180F118CB()
{
  ;
}


// --- Function: sub_180F11946 ---
void sub_180F11946()
{
  ;
}


// --- Function: sub_180F119BA ---
void sub_180F119BA()
{
  ;
}


// --- Function: sub_180F11A23 ---
void sub_180F11A23()
{
  ;
}


// --- Function: sub_180F11AB0 ---
void sub_180F11AB0()
{
  ;
}


// --- Function: sub_180F11B1C ---
void sub_180F11B1C()
{
  ;
}


// --- Function: sub_180F11BCE ---
__int64 sub_180F11BCE()
{
  return sub_180F11C7B();
}


// --- Function: sub_180F11C7B ---
// positive sp value has been detected, the output may be wrong!
void sub_180F11C7B()
{
  ;
}


// --- Function: sub_180F11C8E ---
void sub_180F11C8E()
{
  ;
}


// --- Function: sub_180F11CFE ---
void sub_180F11CFE()
{
  ;
}


// --- Function: sub_180F11D85 ---
void sub_180F11D85()
{
  ;
}


// --- Function: sub_180F11DF1 ---
void sub_180F11DF1()
{
  ;
}


// --- Function: sub_180F11E80 ---
void sub_180F11E80()
{
  ;
}


// --- Function: sub_180F11F1A ---
void sub_180F11F1A()
{
  ;
}


// --- Function: sub_180F11F96 ---
void sub_180F11F96()
{
  ;
}


// --- Function: sub_180F12020 ---
void sub_180F12020()
{
  ;
}


// --- Function: sub_180F1209B ---
void sub_180F1209B()
{
  ;
}


// --- Function: sub_180F12127 ---
void sub_180F12127()
{
  ;
}


// --- Function: sub_180F121A3 ---
void sub_180F121A3()
{
  ;
}


// --- Function: sub_180F12218 ---
void sub_180F12218()
{
  ;
}


// --- Function: sub_180F1227F ---
void sub_180F1227F()
{
  ;
}


// --- Function: sub_180F12309 ---
void sub_180F12309()
{
  ;
}


// --- Function: sub_180F12374 ---
void sub_180F12374()
{
  ;
}


// --- Function: sub_180F12426 ---
void sub_180F12426()
{
  ;
}


// --- Function: sub_180F124EB ---
void sub_180F124EB()
{
  ;
}


// --- Function: sub_180F12551 ---
void sub_180F12551()
{
  ;
}


// --- Function: sub_180F125D5 ---
int __fastcall sub_180F125D5()
{
  int result; // eax

  return (__int16)result;
}


// --- Function: sub_180F1263E ---
void sub_180F1263E()
{
  ;
}


// --- Function: sub_180F126C8 ---
void sub_180F126C8()
{
  ;
}


// --- Function: sub_180F1275D ---
void sub_180F1275D()
{
  ;
}


// --- Function: sub_180F127D2 ---
void sub_180F127D2()
{
  ;
}


// --- Function: sub_180F12859 ---
void sub_180F12859()
{
  ;
}


// --- Function: sub_180F128D3 ---
__int64 __fastcall sub_180F128D3()
{
  __int64 result; // rax

  *(_BYTE *)(result - 117) = __ROR1__(*(_BYTE *)(result - 117), 72);
  return result;
}


// --- Function: sub_180F1296A ---
__int64 __fastcall sub_180F1296A()
{
  __int64 result; // rax

  *(_BYTE *)(result - 117) = __ROR1__(*(_BYTE *)(result - 117), 72);
  return result;
}


// --- Function: sub_180F129E9 ---
__int64 __fastcall sub_180F129E9()
{
  __int64 result; // rax

  *(_BYTE *)(result - 117) = __ROR1__(*(_BYTE *)(result - 117), 72);
  return result;
}


// --- Function: sub_180F12A65 ---
void sub_180F12A65()
{
  ;
}


// --- Function: sub_180F12ACE ---
void sub_180F12ACE()
{
  ;
}


// --- Function: sub_180F12B54 ---
void sub_180F12B54()
{
  ;
}


// --- Function: sub_180F12BBB ---
void sub_180F12BBB()
{
  ;
}


// --- Function: sub_180F12C70 ---
void sub_180F12C70()
{
  ;
}


// --- Function: sub_180F12D30 ---
void sub_180F12D30()
{
  ;
}


// --- Function: sub_180F12D92 ---
__int64 __fastcall sub_180F12D92(__int64 a1)
{
  __int64 result; // rax

  *(_DWORD *)(result - 52) ^= a1;
  *(_DWORD *)(a1 + 88) += 72;
  return result;
}


// --- Function: sub_180F12E19 ---
__int64 __fastcall sub_180F12E19(__int64 a1)
{
  __int64 result; // rax

  *(_DWORD *)(result - 52) ^= a1;
  *(_DWORD *)(a1 + 88) += 72;
  return result;
}


// --- Function: sub_180F12E81 ---
void sub_180F12E81()
{
  ;
}


// --- Function: sub_180F12F0D ---
void sub_180F12F0D()
{
  ;
}


// --- Function: sub_180F12FA3 ---
__int64 sub_180F12FA3()
{
  return sub_180F13005();
}


// --- Function: sub_180F13005 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F13005()
{
  ;
}


// --- Function: sub_180F13018 ---
void sub_180F13018()
{
  ;
}


// --- Function: sub_180F130A6 ---
void sub_180F130A6()
{
  ;
}


// --- Function: sub_180F131B1 ---
void sub_180F131B1()
{
  ;
}


// --- Function: sub_180F1322F ---
void sub_180F1322F()
{
  ;
}


// --- Function: sub_180F132A5 ---
void sub_180F132A5()
{
  ;
}


// --- Function: sub_180F13309 ---
void sub_180F13309()
{
  ;
}


// --- Function: sub_180F13392 ---
void sub_180F13392()
{
  ;
}


// --- Function: sub_180F133FF ---
void sub_180F133FF()
{
  ;
}


// --- Function: sub_180F134B4 ---
void sub_180F134B4()
{
  ;
}


// --- Function: sub_180F13573 ---
void sub_180F13573()
{
  ;
}


// --- Function: sub_180F135D8 ---
__int64 sub_180F135D8()
{
  return sub_180F13649();
}


// --- Function: sub_180F13649 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F13649()
{
  ;
}


// --- Function: sub_180F136CA ---
void sub_180F136CA()
{
  ;
}


// --- Function: sub_180F137EE ---
void sub_180F137EE()
{
  ;
}


// --- Function: sub_180F13869 ---
void sub_180F13869()
{
  ;
}


// --- Function: sub_180F138F2 ---
void sub_180F138F2()
{
  ;
}


// --- Function: sub_180F13969 ---
void sub_180F13969()
{
  ;
}


// --- Function: sub_180F139F6 ---
void sub_180F139F6()
{
  ;
}


// --- Function: sub_180F13A73 ---
void sub_180F13A73()
{
  ;
}


// --- Function: sub_180F13AE8 ---
void sub_180F13AE8()
{
  ;
}


// --- Function: sub_180F13B53 ---
__int64 __fastcall sub_180F13B53(__int64 a1)
{
  __int64 result; // rax

  LOBYTE(a1) = a1 - result;
  *(_DWORD *)(a1 + 91) = result;
  return result;
}


// --- Function: sub_180F13BE4 ---
__int64 __fastcall sub_180F13BE4(__int64 a1)
{
  __int64 result; // rax

  LOBYTE(a1) = a1 - result;
  *(_DWORD *)(a1 + 91) = result;
  return result;
}


// --- Function: sub_180F13C4E ---
void sub_180F13C4E()
{
  ;
}


// --- Function: sub_180F13D05 ---
void sub_180F13D05()
{
  ;
}


// --- Function: sub_180F13DCB ---
__int64 sub_180F13DCB()
{
  MEMORY[0] = 0;
  return sub_180F13E35();
}


// --- Function: sub_180F13E35 ---
void sub_180F13E35()
{
  ;
}


// --- Function: sub_180F13EBA ---
void sub_180F13EBA()
{
  ;
}


// --- Function: sub_180F13F23 ---
void sub_180F13F23()
{
  ;
}


// --- Function: sub_180F13FAE ---
void sub_180F13FAE()
{
  ;
}


// --- Function: sub_180F1404C ---
void sub_180F1404C()
{
  ;
}


// --- Function: sub_180F140BF ---
void sub_180F140BF()
{
  ;
}


// --- Function: sub_180F14146 ---
void sub_180F14146()
{
  ;
}


// --- Function: sub_180F141BC ---
__int64 sub_180F141BC()
{
  return sub_180F1422C();
}


// --- Function: sub_180F1422C ---
// positive sp value has been detected, the output may be wrong!
void sub_180F1422C()
{
  ;
}


// --- Function: sub_180F14246 ---
void sub_180F14246()
{
  ;
}


// --- Function: sub_180F142C1 ---
void sub_180F142C1()
{
  ;
}


// --- Function: sub_180F14335 ---
void sub_180F14335()
{
  ;
}


// --- Function: sub_180F1439E ---
void sub_180F1439E()
{
  ;
}


// --- Function: sub_180F14425 ---
void sub_180F14425()
{
  ;
}


// --- Function: sub_180F1448D ---
void sub_180F1448D()
{
  ;
}


// --- Function: sub_180F14544 ---
void sub_180F14544()
{
  ;
}


// --- Function: sub_180F14604 ---
void sub_180F14604()
{
  ;
}


// --- Function: sub_180F14673 ---
void sub_180F14673()
{
  ;
}


// --- Function: sub_180F146FA ---
void sub_180F146FA()
{
  ;
}


// --- Function: sub_180F14767 ---
void sub_180F14767()
{
  ;
}


// --- Function: sub_180F147F1 ---
void sub_180F147F1()
{
  ;
}


// --- Function: sub_180F14886 ---
void sub_180F14886()
{
  ;
}


// --- Function: sub_180F148F9 ---
void sub_180F148F9()
{
  ;
}


// --- Function: sub_180F1498A ---
void sub_180F1498A()
{
  ;
}


// --- Function: sub_180F14A00 ---
void sub_180F14A00()
{
  ;
}


// --- Function: sub_180F14A8B ---
void sub_180F14A8B()
{
  ;
}


// --- Function: sub_180F14B0C ---
void sub_180F14B0C()
{
  ;
}


// --- Function: sub_180F14B86 ---
void sub_180F14B86()
{
  ;
}


// --- Function: sub_180F14BEE ---
void sub_180F14BEE()
{
  ;
}


// --- Function: sub_180F14C77 ---
__int64 __fastcall sub_180F14C77(__int64 a1, __int64 a2, __int64 a3)
{
  return sub_180F14CD5(a1, a2, a3);
}


// --- Function: sub_180F14CD5 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F14CD5()
{
  ;
}


// --- Function: sub_180F14CE8 ---
void sub_180F14CE8()
{
  ;
}


// --- Function: sub_180F14D9C ---
void sub_180F14D9C()
{
  ;
}


// --- Function: sub_180F14E5D ---
void sub_180F14E5D()
{
  ;
}


// --- Function: sub_180F14EC9 ---
__int64 __fastcall sub_180F14EC9()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F14F50 ---
void sub_180F14F50()
{
  ;
}


// --- Function: sub_180F14FBB ---
void sub_180F14FBB()
{
  ;
}


// --- Function: sub_180F15045 ---
void sub_180F15045()
{
  ;
}


// --- Function: sub_180F150E2 ---
void sub_180F150E2()
{
  ;
}


// --- Function: sub_180F1515F ---
void sub_180F1515F()
{
  ;
}


// --- Function: sub_180F151E6 ---
void sub_180F151E6()
{
  ;
}


// --- Function: sub_180F1525D ---
void sub_180F1525D()
{
  ;
}


// --- Function: sub_180F152E6 ---
void sub_180F152E6()
{
  ;
}


// --- Function: sub_180F15367 ---
_DWORD *__fastcall sub_180F15367(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11,
        __int64 a12,
        __int64 a13,
        __int64 a14,
        __int64 a15,
        __int64 a16,
        __int64 a17,
        __int64 a18,
        __int64 a19,
        __int64 a20,
        __int64 a21,
        __int64 a22,
        __int64 a23,
        __int64 a24,
        __int64 a25,
        __int64 a26,
        __int64 a27,
        __int64 a28,
        __int64 a29)
{
  _DWORD *result; // rax

  *result ^= (unsigned int)result;
  return result;
}


// --- Function: sub_180F153E5 ---
void sub_180F153E5()
{
  ;
}


// --- Function: sub_180F1544E ---
__int64 __fastcall sub_180F1544E(__int64 a1, __int64 a2)
{
  return sub_180F154C4(a1, a2);
}


// --- Function: sub_180F154C4 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F154C4()
{
  ;
}


// --- Function: sub_180F154D7 ---
__int64 sub_180F154D7()
{
  return sub_180F15536();
}


// --- Function: sub_180F15536 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F15536()
{
  ;
}


// --- Function: sub_180F15549 ---
void sub_180F15549()
{
  ;
}


// --- Function: sub_180F155FC ---
void sub_180F155FC()
{
  ;
}


// --- Function: sub_180F156BC ---
void sub_180F156BC()
{
  ;
}


// --- Function: sub_180F15722 ---
void sub_180F15722()
{
  ;
}


// --- Function: sub_180F157A4 ---
void sub_180F157A4()
{
  ;
}


// --- Function: sub_180F1580E ---
void sub_180F1580E()
{
  ;
}


// --- Function: sub_180F15898 ---
void sub_180F15898()
{
  ;
}


// --- Function: sub_180F15930 ---
__int64 __fastcall sub_180F15930()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F159AA ---
void sub_180F159AA()
{
  ;
}


// --- Function: sub_180F15A36 ---
void sub_180F15A36()
{
  ;
}


// --- Function: sub_180F15AAC ---
void sub_180F15AAC()
{
  ;
}


// --- Function: sub_180F15B34 ---
void sub_180F15B34()
{
  ;
}


// --- Function: sub_180F15BB0 ---
void sub_180F15BB0()
{
  ;
}


// --- Function: sub_180F15C24 ---
void __fastcall sub_180F15C24()
{
  __int64 v0; // rax

  *(_BYTE *)(v0 + 72) = __ROR1__(*(_BYTE *)(v0 + 72), 193);
  __indword(0x8Bu);
  JUMPOUT(0x180F15C83i64);
}


// --- Function: sub_180F15C93 ---
void sub_180F15C93()
{
  ;
}


// --- Function: sub_180F15D18 ---
void sub_180F15D18()
{
  ;
}


// --- Function: sub_180F15D87 ---
void sub_180F15D87()
{
  ;
}


// --- Function: sub_180F15E42 ---
__int64 sub_180F15E42()
{
  return sub_180F15EEA();
}


// --- Function: sub_180F15EEA ---
// positive sp value has been detected, the output may be wrong!
void sub_180F15EEA()
{
  ;
}


// --- Function: sub_180F15F04 ---
void sub_180F15F04()
{
  ;
}


// --- Function: sub_180F15F67 ---
void sub_180F15F67()
{
  ;
}


// --- Function: sub_180F15FEA ---
void sub_180F15FEA()
{
  ;
}


// --- Function: sub_180F16057 ---
void sub_180F16057()
{
  ;
}


// --- Function: sub_180F160E3 ---
void sub_180F160E3()
{
  ;
}


// --- Function: sub_180F1617A ---
void sub_180F1617A()
{
  ;
}


// --- Function: sub_180F161EE ---
void sub_180F161EE()
{
  ;
}


// --- Function: sub_180F16276 ---
void sub_180F16276()
{
  ;
}


// --- Function: sub_180F162ED ---
__int64 __fastcall sub_180F162ED()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F1637B ---
__int64 __fastcall sub_180F1637B()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F163F6 ---
void sub_180F163F6()
{
  ;
}


// --- Function: sub_180F1646E ---
void sub_180F1646E()
{
  ;
}


// --- Function: sub_180F164DA ---
void sub_180F164DA()
{
  ;
}


// --- Function: sub_180F16566 ---
void sub_180F16566()
{
  ;
}


// --- Function: sub_180F165D5 ---
void sub_180F165D5()
{
  ;
}


// --- Function: sub_180F16686 ---
__int64 __fastcall sub_180F16686()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F16752 ---
__int64 __fastcall sub_180F16752()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F167B6 ---
__int64 __fastcall sub_180F167B6()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F16837 ---
void sub_180F16837()
{
  ;
}


// --- Function: sub_180F168A8 ---
void sub_180F168A8()
{
  ;
}


// --- Function: sub_180F16939 ---
void sub_180F16939()
{
  ;
}


// --- Function: sub_180F169D2 ---
void sub_180F169D2()
{
  ;
}


// --- Function: sub_180F16A4A ---
void sub_180F16A4A()
{
  ;
}


// --- Function: sub_180F16AD2 ---
void sub_180F16AD2()
{
  ;
}


// --- Function: sub_180F16B48 ---
void sub_180F16B48()
{
  ;
}


// --- Function: sub_180F16BD1 ---
void sub_180F16BD1()
{
  ;
}


// --- Function: sub_180F16C4D ---
void sub_180F16C4D()
{
  ;
}


// --- Function: sub_180F16CC2 ---
void sub_180F16CC2()
{
  ;
}


// --- Function: sub_180F16D28 ---
void sub_180F16D28()
{
  ;
}


// --- Function: sub_180F16DB0 ---
void sub_180F16DB0()
{
  ;
}


// --- Function: sub_180F16E1B ---
void sub_180F16E1B()
{
  ;
}


// --- Function: sub_180F16ED0 ---
__int64 __fastcall sub_180F16ED0()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F16F96 ---
void sub_180F16F96()
{
  ;
}


// --- Function: sub_180F16FFA ---
void sub_180F16FFA()
{
  ;
}


// --- Function: sub_180F17089 ---
void sub_180F17089()
{
  ;
}


// --- Function: sub_180F170F6 ---
void sub_180F170F6()
{
  ;
}


// --- Function: sub_180F17180 ---
void sub_180F17180()
{
  ;
}


// --- Function: sub_180F1721B ---
void sub_180F1721B()
{
  ;
}


// --- Function: sub_180F17294 ---
void sub_180F17294()
{
  ;
}


// --- Function: sub_180F1731F ---
void sub_180F1731F()
{
  ;
}


// --- Function: sub_180F17398 ---
void sub_180F17398()
{
  ;
}


// --- Function: sub_180F17425 ---
__int64 __fastcall sub_180F17425()
{
  __int64 v0; // rax
  __int64 result; // rax
  __int64 v2; // rcx

  result = (*(__int64 (**)(void))(v0 + 1442793544))();
  *(_DWORD *)(result + 72) ^= v2;
  *(_DWORD *)(v2 + 95) = result;
  return result;
}


// --- Function: sub_180F174A8 ---
void sub_180F174A8()
{
  ;
}


// --- Function: sub_180F17520 ---
void sub_180F17520()
{
  ;
}


// --- Function: sub_180F17584 ---
void sub_180F17584()
{
  ;
}


// --- Function: sub_180F1760E ---
void __spoils<> sub_180F1760E()
{
  ;
}


// --- Function: sub_180F17675 ---
void sub_180F17675()
{
  ;
}


// --- Function: sub_180F1772A ---
void sub_180F1772A()
{
  ;
}


// --- Function: sub_180F177EF ---
void __spoils<rdx> sub_180F177EF()
{
  ;
}


// --- Function: sub_180F17853 ---
void sub_180F17853()
{
  ;
}


// --- Function: sub_180F178D9 ---
void sub_180F178D9()
{
  ;
}


// --- Function: sub_180F17947 ---
void sub_180F17947()
{
  ;
}


// --- Function: sub_180F179D6 ---
void sub_180F179D6()
{
  ;
}


// --- Function: sub_180F17A6D ---
void sub_180F17A6D()
{
  ;
}


// --- Function: sub_180F17AE3 ---
void sub_180F17AE3()
{
  ;
}


// --- Function: sub_180F17B6A ---
void sub_180F17B6A()
{
  ;
}


// --- Function: sub_180F17BE0 ---
void sub_180F17BE0()
{
  ;
}


// --- Function: sub_180F17C6B ---
void sub_180F17C6B()
{
  ;
}


// --- Function: sub_180F17CE9 ---
void sub_180F17CE9()
{
  ;
}


// --- Function: sub_180F17D63 ---
void sub_180F17D63()
{
  ;
}


// --- Function: sub_180F17DCA ---
void sub_180F17DCA()
{
  ;
}


// --- Function: sub_180F17E51 ---
void sub_180F17E51()
{
  ;
}


// --- Function: sub_180F17EBA ---
void sub_180F17EBA()
{
  ;
}


// --- Function: sub_180F17F71 ---
void sub_180F17F71()
{
  ;
}


// --- Function: sub_180F18032 ---
void sub_180F18032()
{
  ;
}


// --- Function: sub_180F18095 ---
void sub_180F18095()
{
  ;
}


// --- Function: sub_180F1811C ---
void sub_180F1811C()
{
  ;
}


// --- Function: sub_180F18186 ---
void sub_180F18186()
{
  ;
}


// --- Function: sub_180F18219 ---
void sub_180F18219()
{
  ;
}


// --- Function: sub_180F182B6 ---
void sub_180F182B6()
{
  ;
}


// --- Function: sub_180F18329 ---
void sub_180F18329()
{
  ;
}


// --- Function: sub_180F183B0 ---
void sub_180F183B0()
{
  ;
}


// --- Function: sub_180F18429 ---
void __fastcall sub_180F18429(__int64 a1)
{
  *(_BYTE *)(a1 + 1480689996) = __ROR1__(*(_BYTE *)(a1 + 1480689996), 72);
}


// --- Function: sub_180F184BA ---
void __fastcall sub_180F184BA(__int64 a1)
{
  *(_BYTE *)(a1 + 1480689996) = __ROR1__(*(_BYTE *)(a1 + 1480689996), 72);
}


// --- Function: sub_180F18539 ---
void sub_180F18539()
{
  ;
}


// --- Function: sub_180F185AF ---
void sub_180F185AF()
{
  ;
}


// --- Function: sub_180F186AF ---
void sub_180F186AF()
{
  ;
}


// --- Function: sub_180F1871E ---
void sub_180F1871E()
{
  ;
}


// --- Function: sub_180F187D2 ---
void sub_180F187D2()
{
  ;
}


// --- Function: sub_180F18892 ---
void sub_180F18892()
{
  ;
}


// --- Function: sub_180F188FF ---
void sub_180F188FF()
{
  ;
}


// --- Function: sub_180F18983 ---
void sub_180F18983()
{
  ;
}


// --- Function: sub_180F189EE ---
void sub_180F189EE()
{
  ;
}


// --- Function: sub_180F18A7E ---
void sub_180F18A7E()
{
  ;
}


// --- Function: sub_180F18B15 ---
void sub_180F18B15()
{
  ;
}


// --- Function: sub_180F18B90 ---
void sub_180F18B90()
{
  ;
}


// --- Function: sub_180F18C19 ---
void sub_180F18C19()
{
  ;
}


// --- Function: sub_180F18C8F ---
void sub_180F18C8F()
{
  ;
}


// --- Function: sub_180F18D1E ---
void sub_180F18D1E()
{
  ;
}


// --- Function: sub_180F18DA3 ---
void sub_180F18DA3()
{
  ;
}


// --- Function: sub_180F18E17 ---
void sub_180F18E17()
{
  ;
}


// --- Function: sub_180F18F7E ---
void sub_180F18F7E()
{
  ;
}


// --- Function: sub_180F19030 ---
void sub_180F19030()
{
  ;
}


// --- Function: sub_180F191E8 ---
__int64 __fastcall sub_180F191E8(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        int a5,
        int a6,
        int a7,
        __int64 (*a8)(void))
{
  __int64 result; // rax

  result = a8();
  *(_BYTE *)(result - 64) = __ROR1__(*(_BYTE *)(result - 64), 1);
  return result;
}


// --- Function: sub_180F19263 ---
__int64 __fastcall sub_180F19263(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        int a5,
        int a6,
        int a7,
        __int64 (*a8)(void))
{
  __int64 result; // rax

  result = a8();
  *(_BYTE *)(result - 64) = __ROR1__(*(_BYTE *)(result - 64), 1);
  return result;
}


// --- Function: sub_180F192FD ---
__int64 __fastcall sub_180F192FD(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        int a5,
        int a6,
        int a7,
        __int64 (__fastcall *a8)(__int64))
{
  __int64 result; // rax

  result = a8(a1);
  *(_BYTE *)(result - 64) = __ROR1__(*(_BYTE *)(result - 64), 1);
  return result;
}


// --- Function: sub_180F193A5 ---
void sub_180F193A5()
{
  ;
}


// --- Function: sub_180F1941D ---
void sub_180F1941D()
{
  ;
}


// --- Function: sub_180F194AC ---
void sub_180F194AC()
{
  ;
}


// --- Function: sub_180F19529 ---
void sub_180F19529()
{
  ;
}


// --- Function: sub_180F195B2 ---
void sub_180F195B2()
{
  ;
}


// --- Function: sub_180F1963A ---
void sub_180F1963A()
{
  ;
}


// --- Function: sub_180F196AE ---
void sub_180F196AE()
{
  ;
}


// --- Function: sub_180F19717 ---
void sub_180F19717()
{
  ;
}


// --- Function: sub_180F1979B ---
__int64 sub_180F1979B()
{
  return sub_180F197F5();
}


// --- Function: sub_180F197F5 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F197F5()
{
  ;
}


// --- Function: sub_180F19808 ---
void sub_180F19808()
{
  ;
}


// --- Function: sub_180F198BA ---
__int64 sub_180F198BA()
{
  return sub_180F19962();
}


// --- Function: sub_180F19962 ---
// positive sp value has been detected, the output may be wrong!
void sub_180F19962()
{
  ;
}


// --- Function: sub_180F1997C ---
void sub_180F1997C()
{
  ;
}


// --- Function: sub_180F199E0 ---
void sub_180F199E0()
{
  ;
}


// --- Function: sub_180F19A63 ---
void sub_180F19A63()
{
  ;
}


// --- Function: sub_180F19ACE ---
void sub_180F19ACE()
{
  ;
}


// --- Function: sub_180F19B5E ---
void sub_180F19B5E()
{
  ;
}


// --- Function: sub_180F19BF3 ---
void sub_180F19BF3()
{
  ;
}


// --- Function: sub_180F19C6C ---
void sub_180F19C6C()
{
  ;
}


// --- Function: sub_180F19CF3 ---
void sub_180F19CF3()
{
  ;
}


// --- Function: sub_180F19D69 ---
void sub_180F19D69()
{
  ;
}


// --- Function: sub_180F19DFA ---
__int64 __fastcall sub_180F19DFA()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F19E77 ---
void sub_180F19E77()
{
  ;
}


// --- Function: sub_180F19EEB ---
void sub_180F19EEB()
{
  ;
}


// --- Function: sub_180F19FE3 ---
void sub_180F19FE3()
{
  ;
}


// --- Function: sub_180F1A04A ---
void sub_180F1A04A()
{
  ;
}


// --- Function: sub_180F1A105 ---
void sub_180F1A105()
{
  ;
}


// --- Function: sub_180F1A1C5 ---
void sub_180F1A1C5()
{
  ;
}


// --- Function: sub_180F1A22B ---
void sub_180F1A22B()
{
  ;
}


// --- Function: sub_180F1A2AF ---
void sub_180F1A2AF()
{
  ;
}


// --- Function: sub_180F1A320 ---
void sub_180F1A320()
{
  ;
}


// --- Function: sub_180F1A3AA ---
__int64 __fastcall sub_180F1A3AA()
{
  int v0; // eax

  __debugbreak();
  return v0 | 0x90C44848;
}


// --- Function: sub_180F1A451 ---
__int64 __fastcall sub_180F1A451()
{
  int v0; // eax

  __debugbreak();
  return v0 | 0x90C44848;
}


// --- Function: sub_180F1A4D0 ---
void sub_180F1A4D0()
{
  ;
}


// --- Function: sub_180F1A558 ---
void sub_180F1A558()
{
  ;
}


// --- Function: sub_180F1A5CF ---
void sub_180F1A5CF()
{
  ;
}


// --- Function: sub_180F1A659 ---
void sub_180F1A659()
{
  ;
}


// --- Function: sub_180F1A6D3 ---
void sub_180F1A6D3()
{
  ;
}


// --- Function: sub_180F1A74E ---
void sub_180F1A74E()
{
  ;
}


// --- Function: sub_180F1A7B6 ---
void sub_180F1A7B6()
{
  ;
}


// --- Function: sub_180F1A842 ---
void sub_180F1A842()
{
  ;
}


// --- Function: sub_180F1A8AE ---
void sub_180F1A8AE()
{
  ;
}


// --- Function: sub_180F1A963 ---
void sub_180F1A963()
{
  ;
}


// --- Function: sub_180F1AA22 ---
void sub_180F1AA22()
{
  ;
}


// --- Function: sub_180F1AA84 ---
void sub_180F1AA84()
{
  ;
}


// --- Function: sub_180F1AB06 ---
void sub_180F1AB06()
{
  ;
}


// --- Function: sub_180F1AB78 ---
void sub_180F1AB78()
{
  ;
}


// --- Function: sub_180F1AC0C ---
void sub_180F1AC0C()
{
  ;
}


// --- Function: sub_180F1ACA7 ---
void sub_180F1ACA7()
{
  ;
}


// --- Function: sub_180F1AD1B ---
__int64 __fastcall sub_180F1AD1B()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F1ADA5 ---
__int64 __fastcall sub_180F1ADA5()
{
  char v0; // fl
  __int64 result; // rax

  BYTE1(result) = v0;
  return result;
}


// --- Function: sub_180F1AE1C ---
void sub_180F1AE1C()
{
  ;
}


// --- Function: sub_180F1AEA5 ---
void __fastcall sub_180F1AEA5(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11,
        __int64 a12,
        __int64 a13,
        __int64 a14,
        __int64 a15,
        __int64 a16,
        __int64 a17,
        __int64 a18,
        __int64 a19,
        __int64 a20,
        __int64 a21,
        __int64 a22,
        __int64 a23,
        __int64 a24,
        __int64 a25,
        __int64 a26,
        __int64 a27,
        __int64 a28,
        __int64 a29,
        __int64 a30,
        __int64 a31,
        __int64 a32,
        __int64 a33,
        __int64 a34,
        __int64 a35,
        __int64 a36,
        __int64 a37,
        __int64 a38,
        __int64 a39,
        __int64 a40,
        __int64 a41,
        __int64 a42,
        __int64 a43,
        __int64 a44,
        __int64 a45,
        __int64 a46,
        __int64 a47,
        __int64 a48,
        __int64 a49,
        __int64 a50,
        __int64 a51,
        __int64 a52,
        __int64 a53,
        __int64 a54,
        __int64 a55,
        __int64 a56,
        __int64 a57,
        __int64 a58,
        __int64 a59,
        __int64 a60,
        __int64 a61,
        __int64 a62,
        __int64 a63)
{
  ;
}


// --- Function: sub_180F1AF36 ---
void sub_180F1AF36()
{
  ;
}


// --- Function: sub_180F1AFAC ---
void __fastcall sub_180F1AFAC(
        __int64 a1,
        __int64 a2,
        __int64 a3,
        __int64 a4,
        __int64 a5,
        __int64 a6,
        __int64 a7,
        __int64 a8,
        __int64 a9,
        __int64 a10,
        __int64 a11,
        __int64 a12,
        __int64 a13,
        __int64 a14,
        __int64 a15,
        __int64 a16,
        __int64 a17,
        __int64 a18,
        __int64 a19,
        __int64 a20,
        __int64 a21,
        __int64 a22,
        __int64 a23,
        __int64 a24,
        __int64 a25,
        __int64 a26,
        __int64 a27,
        __int64 a28,
        __int64 a29,
        __int64 a30,
        __int64 a31,
        __int64 a32,
        __int64 a33,
        __int64 a34,
        __int64 a35,
        __int64 a36,
        __int64 a37,
        __int64 a38,
        __int64 a39,
        __int64 a40,
        __int64 a41,
        __int64 a42,
        __int64 a43,
        __int64 a44,
        __int64 a45,
        __int64 a46,
        __int64 a47,
        __int64 a48,
        __int64 a49,
        __int64 a50,
        __int64 a51,
        __int64 a52,
        __int64 a53,
        __int64 a54,
        __int64 a55,
        __int64 a56,
        __int64 a57,
        __int64 a58,
        __int64 a59,
        __int64 a60,
        __int64 a61,
        __int64 a62,
        __int64 a63)
{
  ;
}


// --- Function: sub_180F1B01C ---
void sub_180F1B01C()
{
  ;
}


// --- Function: sub_180F1B0A8 ---
void sub_180F1B0A8()
{
  ;
}


// --- Function: sub_180F1B118 ---
void sub_180F1B118()
{
  ;
}


// --- Function: sub_180F1B1C9 ---
void sub_180F1B1C9()
{
  ;
}


// --- Function: sub_180F1B28C ---
void sub_180F1B28C()
{
  ;
}


// --- Function: sub_180F1B2EE ---
void sub_180F1B2EE()
{
  ;
}


// --- Function: sub_180F1B37B ---
void sub_180F1B37B()
{
  ;
}


// --- Function: sub_180F1B3E6 ---
void sub_180F1B3E6()
{
  ;
}


// --- Function: sub_180F1B471 ---
void sub_180F1B471()
{
  ;
}


// --- Function: sub_180F1B507 ---
void sub_180F1B507()
{
  ;
}


// --- Function: sub_180F1B582 ---
void sub_180F1B582()
{
  ;
}


// --- Function: sub_180F1B60A ---
void sub_180F1B60A()
{
  ;
}


// --- Function: sub_180F1B683 ---
void sub_180F1B683()
{
  ;
}


// --- Function: sub_180F1B70F ---
void sub_180F1B70F()
{
  ;
}


// --- Function: sub_180F1B78D ---
void sub_180F1B78D()
{
  ;
}


// --- Function: sub_180F1B805 ---
void sub_180F1B805()
{
  ;
}


// --- Function: sub_180F1B870 ---
// positive sp value has been detected, the output may be wrong!
__int64 __fastcall sub_180F1B870(char a1)
{
  __int64 result; // rax
  char v2[20]; // [rsp-8h] [rbp-28h] BYREF

  strcpy(v2, "ObDereferenceObject");
  result = 3259498635i64;
  MEMORY[0xC24800CC] += a1;
  return result;
}


// --- Function: sub_180F1B903 ---
void sub_180F1B903()
{
  ;
}


// --- Function: sub_180F1B971 ---
void sub_180F1B971()
{
  ;
}


// --- Function: sub_180F1BA29 ---
void sub_180F1BA29()
{
  ;
}


// --- Function: sub_180F1BAE8 ---
void sub_180F1BAE8()
{
  ;
}


// --- Function: sub_180F1BB4E ---
void sub_180F1BB4E()
{
  ;
}


// --- Function: sub_180F1BBD0 ---
void sub_180F1BBD0()
{
  ;
}


// --- Function: sub_180F1BC3C ---
void sub_180F1BC3C()
{
  ;
}


// --- Function: sub_180F1BCC8 ---
void sub_180F1BCC8()
{
  ;
}


// --- Function: sub_180F1BD5E ---
void sub_180F1BD5E()
{
  ;
}


// --- Function: sub_180F1BDD4 ---
void sub_180F1BDD4()
{
  ;
}


// --- Function: sub_180F1BE5C ---
void sub_180F1BE5C()
{
  ;
}


// --- Function: sub_180F1BED3 ---
void sub_180F1BED3()
{
  ;
}


// --- Function: sub_180F1BF5D ---
void sub_180F1BF5D()
{
  ;
}


// --- Function: sub_180F1BFE1 ---
void sub_180F1BFE1()
{
  ;
}


// --- Function: sub_180F1C05B ---
void sub_180F1C05B()
{
  ;
}


// --- Function: sub_180F1C0BF ---
void sub_180F1C0BF()
{
  ;
}


// --- Function: sub_180F1C146 ---
void sub_180F1C146()
{
  ;
}


// --- Function: sub_180F1C1B0 ---
void sub_180F1C1B0()
{
  ;
}


// --- Function: sub_180F1C265 ---
void sub_180F1C265()
{
  ;
}


// --- Function: DllEntryPoint ---
BOOL __stdcall DllEntryPoint(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpReserved)
{
  char *v3; // rax
  __int64 v4; // rcx

  v3 = &byte_18103501F;
  LODWORD(v4) = 2257;
  do
  {
    *v3++ ^= 0x23u;
    v4 = (unsigned int)(v4 - 1);
  }
  while ( (_DWORD)v4 );
  return ((__int64 (__fastcall *)(__int64, DWORD, LPVOID))(v3 - 2257))(v4, fdwReason, lpReserved);
}


