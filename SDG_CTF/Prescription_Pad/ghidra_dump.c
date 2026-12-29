
// Function: _DT_INIT

void _DT_INIT(void)

{
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    (*(code *)PTR___gmon_start___00103fe8)();
  }
  return;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103fa8)();
  return;
}


// Function: FUN_001010e0

undefined1 FUN_001010e0(int param_1,undefined8 *param_2)

{
  char *__s;
  int iVar1;
  byte bVar2;
  char cVar3;
  int iVar4;
  size_t sVar5;
  long lVar6;
  char cVar7;
  uint uVar8;
  int iVar9;
  undefined1 uVar10;
  uint uVar11;
  uint uVar12;
  
  if (param_1 == 2) {
    __s = (char *)param_2[1];
    sVar5 = strlen(__s);
    iVar1 = DAT_00104020;
    if (0 < DAT_00104020) {
      uVar12 = 0;
      iVar9 = 0;
      do {
        iVar9 = iVar9 + 1;
        uVar11 = uVar12 + 1;
        switch((&DAT_00104040)[(int)uVar12]) {
        case 0x10:
          lVar6 = (long)DAT_00104580;
          if (DAT_00104580 < 0x100) {
            DAT_00104580 = DAT_00104580 + 1;
            (&DAT_001045a0)[lVar6] = (&DAT_00104040)[(int)uVar11];
          }
          goto LAB_001012b5;
        case 0x11:
          uVar12 = uVar11;
          if (0 < DAT_00104580) {
            DAT_00104580 = DAT_00104580 + -1;
          }
          break;
        case 0x12:
          lVar6 = (long)DAT_00104580;
          uVar8 = DAT_00104580 - 1;
          uVar12 = uVar11;
          if (uVar8 < 0xff) {
            DAT_00104580 = DAT_00104580 + 1;
            (&DAT_001045a0)[lVar6] = (&DAT_001045a0)[(int)uVar8];
          }
          break;
        default:
          __fprintf_chk(stderr,2,"Unknown opcode 0x%02x at pc=%d\n");
          return 2;
        case 0x20:
          if (DAT_00104580 < 1) {
LAB_001015b1:
            bVar2 = 0;
LAB_001015ba:
            lVar6 = (long)DAT_00104580;
          }
          else {
            bVar2 = (&DAT_001045a0)[DAT_00104580 + -1];
            if (DAT_00104580 + -1 == 0) {
LAB_00101605:
              DAT_00104580 = 0;
              goto LAB_001015ba;
            }
            DAT_00104580 = DAT_00104580 + -2;
            uVar12 = uVar11;
            if (0xff < DAT_00104580) break;
            lVar6 = (long)DAT_00104580;
            bVar2 = bVar2 + (&DAT_001045a0)[lVar6];
          }
LAB_001015bd:
          DAT_00104580 = DAT_00104580 + 1;
          (&DAT_001045a0)[lVar6] = bVar2;
          uVar12 = uVar11;
          break;
        case 0x21:
          if (DAT_00104580 < 1) {
            cVar7 = '\0';
LAB_001015ed:
            lVar6 = (long)DAT_00104580;
            bVar2 = -cVar7;
          }
          else {
            cVar7 = (&DAT_001045a0)[DAT_00104580 + -1];
            if (DAT_00104580 + -1 == 0) {
              DAT_00104580 = 0;
              goto LAB_001015ed;
            }
            DAT_00104580 = DAT_00104580 + -2;
            uVar12 = uVar11;
            if (0xff < DAT_00104580) break;
            lVar6 = (long)DAT_00104580;
            bVar2 = (&DAT_001045a0)[lVar6] - cVar7;
          }
          goto LAB_0010159f;
        case 0x22:
          if (DAT_00104580 < 1) goto LAB_001015b1;
          bVar2 = (&DAT_001045a0)[DAT_00104580 + -1];
          if (DAT_00104580 + -1 == 0) goto LAB_00101605;
          DAT_00104580 = DAT_00104580 + -2;
          uVar12 = uVar11;
          if (DAT_00104580 < 0x100) {
            lVar6 = (long)DAT_00104580;
            bVar2 = bVar2 ^ (&DAT_001045a0)[lVar6];
            goto LAB_001015bd;
          }
          break;
        case 0x23:
          if (DAT_00104580 < 1) {
LAB_001015d1:
            cVar7 = '\0';
            lVar6 = (long)DAT_00104580;
          }
          else {
            iVar4 = DAT_00104580 + -1;
            if (iVar4 == 0) {
              DAT_00104580 = 0;
              goto LAB_001015d1;
            }
            DAT_00104580 = DAT_00104580 + -2;
            uVar12 = uVar11;
            if (0xff < DAT_00104580) break;
            lVar6 = (long)DAT_00104580;
            cVar7 = (&DAT_001045a0)[iVar4] * (&DAT_001045a0)[lVar6];
          }
          DAT_00104580 = DAT_00104580 + 1;
          (&DAT_001045a0)[lVar6] = cVar7;
          uVar12 = uVar11;
          break;
        case 0x24:
          if (0 < DAT_00104580) {
            iVar4 = DAT_00104580 + -1;
            if (iVar4 != 0) {
              DAT_00104580 = DAT_00104580 + -2;
              uVar12 = uVar11;
              if (DAT_00104580 < 0x100) {
                lVar6 = (long)DAT_00104580;
                bVar2 = (&DAT_001045a0)[lVar6] << ((&DAT_001045a0)[iVar4] & 7) |
                        (byte)(&DAT_001045a0)[lVar6] >> 8 - ((&DAT_001045a0)[iVar4] & 7);
                goto LAB_0010159f;
              }
              break;
            }
LAB_001015fa:
            DAT_00104580 = 0;
          }
LAB_0010159a:
          bVar2 = 0;
          lVar6 = (long)DAT_00104580;
LAB_0010159f:
          DAT_00104580 = DAT_00104580 + 1;
          (&DAT_001045a0)[lVar6] = bVar2;
          uVar12 = uVar11;
          break;
        case 0x25:
          if (DAT_00104580 < 1) goto LAB_0010159a;
          iVar4 = DAT_00104580 + -1;
          if (iVar4 == 0) goto LAB_001015fa;
          DAT_00104580 = DAT_00104580 + -2;
          uVar12 = uVar11;
          if (DAT_00104580 < 0x100) {
            lVar6 = (long)DAT_00104580;
            bVar2 = (&DAT_001045a0)[lVar6] & (&DAT_001045a0)[iVar4];
            goto LAB_0010159f;
          }
          break;
        case 0x30:
          lVar6 = (long)DAT_00104580;
          if (DAT_00104580 < 0x100) {
            DAT_00104580 = DAT_00104580 + 1;
            (&DAT_001045a0)[lVar6] = (&DAT_00104480)[(byte)(&DAT_00104040)[(int)uVar11]];
          }
          goto LAB_001012b5;
        case 0x31:
          uVar10 = 0;
          if (0 < DAT_00104580) {
            DAT_00104580 = DAT_00104580 + -1;
            uVar10 = (&DAT_001045a0)[DAT_00104580];
          }
          (&DAT_00104480)[(int)(uint)(byte)(&DAT_00104040)[(int)uVar11]] = uVar10;
          uVar12 = uVar12 + 2;
          break;
        case 0x40:
          cVar7 = '\0';
          if ((int)(uint)(byte)(&DAT_00104040)[(int)uVar11] < (int)sVar5) {
            cVar7 = __s[(byte)(&DAT_00104040)[(int)uVar11]];
          }
          lVar6 = (long)DAT_00104580;
          if (DAT_00104580 < 0x100) {
            DAT_00104580 = DAT_00104580 + 1;
            (&DAT_001045a0)[lVar6] = cVar7;
          }
LAB_001012b5:
          uVar12 = uVar12 + 2;
          break;
        case 0x50:
          if (DAT_00104580 < 1) {
            cVar7 = '\0';
            cVar3 = '\0';
          }
          else {
            cVar7 = (&DAT_001045a0)[DAT_00104580 + -1];
            if (DAT_00104580 + -1 == 0) {
              cVar3 = '\0';
              DAT_00104580 = 0;
            }
            else {
              DAT_00104580 = DAT_00104580 + -2;
              cVar3 = (&DAT_001045a0)[DAT_00104580];
            }
          }
          DAT_00104460 = (uint)(cVar3 == cVar7);
          uVar12 = uVar11;
          break;
        case 0x60:
          if (DAT_00104460 != 0) goto switchD_0010115a_caseD_62;
LAB_00101223:
          uVar12 = uVar12 + 3;
          break;
        case 0x61:
          if (DAT_00104460 != 0) goto LAB_00101223;
        case 0x62:
switchD_0010115a_caseD_62:
          uVar12 = (uint)*(ushort *)(&DAT_00104040 + (int)uVar11);
          break;
        case 0x70:
          return (&DAT_00104040)[(int)uVar11];
        case 0x71:
          puts("Correct!");
          return 0;
        case 0x72:
          puts("Wrong.");
          return 1;
        }
      } while (((int)uVar12 < iVar1) && (iVar9 < 100000));
      if (iVar9 == 100000) {
        fwrite("Execution limit exceeded\n",1,0x19,stderr);
        return 2;
      }
    }
  }
  else {
    __printf_chk(2,"Usage: %s <passphrase>\n",*param_2);
  }
  return 1;
}


// Function: entry

void processEntry entry(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)
            (FUN_001010e0,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: FUN_00101640

/* WARNING: Removing unreachable block (ram,0x00101653) */
/* WARNING: Removing unreachable block (ram,0x0010165f) */

void FUN_00101640(void)

{
  return;
}


// Function: FUN_00101670

/* WARNING: Removing unreachable block (ram,0x00101694) */
/* WARNING: Removing unreachable block (ram,0x001016a0) */

void FUN_00101670(void)

{
  return;
}


// Function: _FINI_0

void _FINI_0(void)

{
  if (DAT_00104448 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(PTR_LOOP_00104008);
    }
    FUN_00101640();
    DAT_00104448 = 1;
    return;
  }
  return;
}


// Function: _DT_FINI

void _DT_FINI(void)

{
  return;
}

