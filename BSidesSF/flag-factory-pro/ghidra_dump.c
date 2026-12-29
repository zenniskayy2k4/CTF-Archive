
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00104fd0 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00104fd0)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00104ff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00104fc0)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001011c3) */
/* WARNING: Removing unreachable block (ram,0x001011cf) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101204) */
/* WARNING: Removing unreachable block (ram,0x00101210) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00104fe0 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: rand_int

uint rand_int(uint param_1)

{
  size_t sVar1;
  ushort local_12;
  uint local_10;
  uint local_c;
  
  if ((int)param_1 < 1) {
    local_10 = 0;
  }
  else {
    for (local_c = 1; local_c < param_1; local_c = local_c << 1) {
    }
    local_c = local_c - 1;
    do {
      local_12 = 0;
      sVar1 = fread(&local_12,1,2,urandom_fp);
      if (sVar1 != 2) {
        fwrite("Failed to read randomness\n",1,0x1a,stderr);
        return 0;
      }
      local_10 = local_12 & local_c;
    } while (param_1 <= local_10);
  }
  return local_10;
}


// Function: apply_gate

uint apply_gate(ushort param_1,ushort param_2,byte param_3,long param_4)

{
  uint uVar1;
  undefined7 uVar2;
  bool bVar3;
  bool bVar4;
  
  bVar3 = *(char *)(param_4 + (ulong)param_1) != '\0';
  bVar4 = *(char *)(param_4 + (ulong)param_2) != '\0';
  uVar2 = (undefined7)
          ((ulong)((long)&switchD_0010137e::switchdataD_0010303c +
                  (long)(int)(&switchD_0010137e::switchdataD_0010303c)[(uint)param_3]) >> 8);
  switch((uint)param_3) {
  case 0:
    uVar1 = (uint)(bVar3 && bVar4);
    break;
  case 1:
    uVar1 = (uint)(bVar3 || bVar4);
    break;
  case 2:
    uVar1 = (uint)(bVar3 != bVar4);
    break;
  case 3:
    uVar1 = (uint)(!bVar3 || !bVar4);
    break;
  case 4:
    uVar1 = (uint)(!bVar3 && !bVar4);
    break;
  case 5:
    uVar1 = (uint)(bVar3 == bVar4);
    break;
  case 6:
    uVar1 = (uint)bVar4 | (uint)CONCAT71(uVar2,!bVar3);
    break;
  case 7:
    uVar1 = (uint)bVar3 & (uint)CONCAT71(uVar2,!bVar4);
    break;
  default:
    uVar1 = 0;
  }
  return uVar1;
}


// Function: generate_circuit

void generate_circuit(long param_1,long param_2)

{
  int iVar1;
  undefined1 uVar2;
  undefined2 local_28;
  undefined2 local_26;
  undefined4 local_24;
  undefined4 local_20;
  undefined4 local_1c;
  
  for (local_1c = 0; local_1c < 0x7d; local_1c = local_1c + 1) {
    uVar2 = rand_int(2);
    *(undefined1 *)(param_1 + local_1c) = uVar2;
  }
  for (local_20 = 0; local_20 < 0x19; local_20 = local_20 + 1) {
    iVar1 = local_20 * 10;
    for (local_24 = 0; local_24 < 10; local_24 = local_24 + 1) {
      if (local_20 == 0) {
        local_26 = rand_int(5);
        local_28 = rand_int(5);
      }
      else {
        local_26 = rand_int(5);
        local_26 = local_26 + (short)local_20 * 5;
        local_28 = rand_int(10);
        local_28 = local_28 + ((short)local_20 + -1) * 10 + 0x7d;
      }
      uVar2 = rand_int(8);
      *(short *)((long)(local_24 + iVar1) * 6 + param_2) = local_26;
      *(short *)((long)(local_24 + iVar1) * 6 + param_2 + 2) = local_28;
      *(undefined1 *)((long)(local_24 + iVar1) * 6 + param_2 + 4) = uVar2;
      uVar2 = apply_gate(local_26,local_28,uVar2,param_1);
      *(undefined1 *)((local_24 + local_20 * 10 + 0x7d) + param_1) = uVar2;
    }
  }
  return;
}


// Function: base64_encode

void * base64_encode(long param_1,ulong param_2,long *param_3)

{
  long lVar1;
  uint uVar2;
  void *pvVar3;
  uint uVar4;
  uint uVar5;
  long local_18;
  ulong local_10;
  
  pvVar3 = malloc(((param_2 + 2) / 3) * 4 + 1);
  if (pvVar3 == (void *)0x0) {
    pvVar3 = (void *)0x0;
  }
  else {
    local_18 = 0;
    for (local_10 = 0; local_10 + 2 < param_2; local_10 = local_10 + 3) {
      uVar4 = (uint)*(byte *)(local_10 + param_1) << 0x10;
      uVar5 = uVar4 | (uint)*(byte *)(param_1 + local_10 + 1) << 8;
      uVar2 = (uint)*(byte *)(param_1 + local_10 + 2);
      *(char *)((long)pvVar3 + local_18) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[uVar4 >> 0x12];
      *(char *)((long)pvVar3 + local_18 + 1) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
           [(uVar5 & 0x3f000) >> 0xc];
      lVar1 = local_18 + 3;
      *(char *)((long)pvVar3 + local_18 + 2) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
           [(uVar2 | uVar5) >> 6 & 0x3f];
      local_18 = local_18 + 4;
      *(char *)((long)pvVar3 + lVar1) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[uVar2 & 0x3f];
    }
    if (local_10 < param_2) {
      uVar2 = (uint)*(byte *)(local_10 + param_1) << 0x10;
      *(char *)((long)pvVar3 + local_18) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[uVar2 >> 0x12];
      if (local_10 + 1 < param_2) {
        uVar4 = (uint)*(byte *)(param_1 + local_10 + 1) << 8;
        *(char *)((long)pvVar3 + local_18 + 1) =
             "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
             [(uVar2 | uVar4) >> 0xc & 0x3f];
        lVar1 = local_18 + 3;
        *(char *)((long)pvVar3 + local_18 + 2) =
             "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
             [(uVar4 & 0xfc0) >> 6];
        local_18 = local_18 + 4;
        *(undefined1 *)(lVar1 + (long)pvVar3) = 0x3d;
      }
      else {
        *(char *)((long)pvVar3 + local_18 + 1) =
             "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[uVar2 >> 0xc & 0x3f]
        ;
        lVar1 = local_18 + 3;
        *(undefined1 *)(local_18 + 2 + (long)pvVar3) = 0x3d;
        local_18 = local_18 + 4;
        *(undefined1 *)(lVar1 + (long)pvVar3) = 0x3d;
      }
    }
    *(undefined1 *)(local_18 + (long)pvVar3) = 0;
    if (param_3 != (long *)0x0) {
      *param_3 = local_18;
    }
  }
  return pvVar3;
}


// Function: build_circuit_blob

void * build_circuit_blob(long param_1,long param_2,int param_3,size_t *param_4)

{
  long lVar1;
  undefined1 uVar2;
  char cVar3;
  undefined2 uVar4;
  undefined2 uVar5;
  size_t __size;
  void *pvVar6;
  undefined4 local_18;
  undefined4 local_14;
  undefined8 local_10;
  
  if (param_3 == 0) {
    __size = 0x5dc;
  }
  else {
    __size = 0x659;
  }
  pvVar6 = malloc(__size);
  if (pvVar6 == (void *)0x0) {
    pvVar6 = (void *)0x0;
  }
  else {
    local_10 = 0;
    if (param_3 != 0) {
      for (local_14 = 0; local_14 < 0x7d; local_14 = local_14 + 1) {
        *(bool *)((long)pvVar6 + (long)local_14) = *(char *)(param_1 + local_14) != '\0';
      }
      local_10 = 0x7d;
    }
    for (local_18 = 0; local_18 < 0xfa; local_18 = local_18 + 1) {
      uVar4 = *(undefined2 *)(param_2 + (long)local_18 * 6);
      uVar5 = *(undefined2 *)(param_2 + (long)local_18 * 6 + 2);
      uVar2 = *(undefined1 *)(param_2 + (long)local_18 * 6 + 4);
      cVar3 = *(char *)(param_1 + (local_18 + 0x7d));
      *(char *)(local_10 + (long)pvVar6) = (char)((ushort)uVar4 >> 8);
      *(char *)(local_10 + 1 + (long)pvVar6) = (char)uVar4;
      *(char *)(local_10 + 2 + (long)pvVar6) = (char)((ushort)uVar5 >> 8);
      *(char *)(local_10 + 3 + (long)pvVar6) = (char)uVar5;
      lVar1 = local_10 + 5;
      *(undefined1 *)((long)pvVar6 + local_10 + 4) = uVar2;
      local_10 = local_10 + 6;
      *(bool *)((long)pvVar6 + lVar1) = cVar3 != '\0';
    }
    if (param_4 != (size_t *)0x0) {
      *param_4 = __size;
    }
  }
  return pvVar6;
}


// Function: print_wrapped_base64

void print_wrapped_base64(long param_1,ulong param_2)

{
  undefined8 local_18;
  undefined8 local_10;
  
  for (local_10 = 0; local_10 < param_2; local_10 = local_10 + local_18) {
    local_18 = param_2 - local_10;
    if (0x48 < local_18) {
      local_18 = 0x48;
    }
    fwrite((void *)(param_1 + local_10),1,local_18,stdout);
    fputc(10,stdout);
  }
  return;
}


// Function: base32_value

int base32_value(int param_1)

{
  if ((param_1 < 0x41) || (0x5a < param_1)) {
    if ((param_1 < 0x30) || (0x35 < param_1)) {
      param_1 = -1;
    }
    else {
      param_1 = param_1 + -0x16;
    }
  }
  else {
    param_1 = param_1 + -0x41;
  }
  return param_1;
}


// Function: parse_product_key

bool parse_product_key(char *param_1,long param_2)

{
  int iVar1;
  size_t sVar2;
  bool bVar3;
  int local_14;
  int local_10;
  int local_c;
  
  sVar2 = strlen(param_1);
  if (sVar2 == 0x1d) {
    if ((((param_1[5] == '-') && (param_1[0xb] == '-')) && (param_1[0x11] == '-')) &&
       (param_1[0x17] == '-')) {
      local_c = 0;
      for (local_10 = 0; local_10 < 0x1d; local_10 = local_10 + 1) {
        if (param_1[local_10] != '-') {
          iVar1 = base32_value((int)param_1[local_10]);
          if (iVar1 < 0) {
            return false;
          }
          for (local_14 = 4; -1 < local_14; local_14 = local_14 + -1) {
            *(byte *)(param_2 + local_c) = (byte)(iVar1 >> ((byte)local_14 & 0x1f)) & 1;
            local_c = local_c + 1;
          }
        }
      }
      bVar3 = local_c == 0x7d;
    }
    else {
      bVar3 = false;
    }
  }
  else {
    bVar3 = false;
  }
  return bVar3;
}


// Function: validate_key_bits

undefined8 validate_key_bits(long param_1,long param_2,long param_3)

{
  char local_188 [375];
  char local_11;
  int local_10;
  int local_c;
  
  for (local_c = 0; local_c < 0x7d; local_c = local_c + 1) {
    local_188[local_c] = *(char *)(param_1 + local_c) != '\0';
  }
  local_10 = 0;
  while( true ) {
    if (0xf9 < local_10) {
      return 1;
    }
    local_11 = apply_gate(*(undefined2 *)(param_3 + (long)local_10 * 6),
                          *(undefined2 *)(param_3 + (long)local_10 * 6 + 2),
                          *(undefined1 *)(param_3 + (long)local_10 * 6 + 4),local_188);
    local_188[local_10 + 0x7d] = local_11;
    if ((bool)local_11 != (*(char *)(param_2 + (local_10 + 0x7d)) != '\0')) break;
    local_10 = local_10 + 1;
  }
  return 0;
}


// Function: read_entire_file

void * read_entire_file(char *param_1,size_t *param_2)

{
  int iVar1;
  FILE *__stream;
  int *piVar2;
  char *pcVar3;
  void *__ptr;
  size_t __n;
  size_t sVar4;
  
  __stream = fopen(param_1,"rb");
  if (__stream == (FILE *)0x0) {
    piVar2 = __errno_location();
    pcVar3 = strerror(*piVar2);
    fprintf(stderr,"Failed to open %s: %s\n",param_1,pcVar3);
    __ptr = (void *)0x0;
  }
  else {
    iVar1 = fseek(__stream,0,2);
    if (iVar1 == 0) {
      __n = ftell(__stream);
      if ((long)__n < 0) {
        fprintf(stderr,"Failed to tell %s\n",param_1);
        fclose(__stream);
        __ptr = (void *)0x0;
      }
      else {
        iVar1 = fseek(__stream,0,0);
        if (iVar1 == 0) {
          __ptr = malloc(__n + 1);
          if (__ptr == (void *)0x0) {
            fprintf(stderr,"Out of memory reading %s\n",param_1);
            fclose(__stream);
            __ptr = (void *)0x0;
          }
          else {
            sVar4 = fread(__ptr,1,__n,__stream);
            if ((sVar4 != __n) && (iVar1 = ferror(__stream), iVar1 != 0)) {
              fprintf(stderr,"Failed to read %s\n",param_1);
              free(__ptr);
              fclose(__stream);
              return (void *)0x0;
            }
            *(undefined1 *)(sVar4 + (long)__ptr) = 0;
            if (param_2 != (size_t *)0x0) {
              *param_2 = sVar4;
            }
            fclose(__stream);
          }
        }
        else {
          fprintf(stderr,"Failed to rewind %s\n",param_1);
          fclose(__stream);
          __ptr = (void *)0x0;
        }
      }
    }
    else {
      fprintf(stderr,"Failed to seek %s\n",param_1);
      fclose(__stream);
      __ptr = (void *)0x0;
    }
  }
  return __ptr;
}


// Function: trim_trailing_whitespace

void trim_trailing_whitespace(char *param_1)

{
  ushort **ppuVar1;
  size_t local_10;
  
  local_10 = strlen(param_1);
  while( true ) {
    if (local_10 == 0) {
      return;
    }
    ppuVar1 = __ctype_b_loc();
    if (((*ppuVar1)[(byte)param_1[local_10 - 1]] & 0x2000) == 0) break;
    param_1[local_10 - 1] = '\0';
    local_10 = local_10 - 1;
  }
  return;
}


// Function: main

undefined8 main(void)

{
  int iVar1;
  int *piVar2;
  char *pcVar3;
  undefined8 uVar4;
  undefined1 local_938 [128];
  undefined1 local_8b8 [384];
  undefined1 local_738 [1504];
  undefined8 local_158;
  undefined8 local_150;
  char local_148 [264];
  size_t local_40;
  long local_38;
  void *local_30;
  void *local_28;
  char *local_20;
  void *local_18;
  char *local_10;
  
  urandom_fp = fopen("/dev/urandom","rb");
  if (urandom_fp == (FILE *)0x0) {
    piVar2 = __errno_location();
    pcVar3 = strerror(*piVar2);
    fprintf(stderr,"Failed to open /dev/urandom: %s\n",pcVar3);
    uVar4 = 1;
  }
  else {
    local_38 = 0;
    local_10 = (char *)read_entire_file("flag.txt",&local_38);
    if (local_10 == (char *)0x0) {
      fclose(urandom_fp);
      uVar4 = 1;
    }
    else {
      local_40 = 0;
      local_18 = (void *)read_entire_file("banner.txt",&local_40);
      if (local_18 == (void *)0x0) {
        free(local_10);
        fclose(urandom_fp);
        uVar4 = 1;
      }
      else {
        if ((local_40 != 0) &&
           (fwrite(local_18,1,local_40,stdout), *(char *)((long)local_18 + (local_40 - 1)) != '\n'))
        {
          fputc(10,stdout);
        }
        local_20 = 
        "Commands:\n  help  Show this help message\n  makeflag  Generate a flag (licensed only)\n  register  Enter a registration key\n  exit  Exit the program\n"
        ;
        while( true ) {
          fputc(10,stdout);
          if (licensed == 0) {
            puts("WARNING: Trial Expired. Functionality Limited!");
          }
          fwrite("ffpro> ",1,7,stdout);
          pcVar3 = fgets(local_148,0x100,stdin);
          if (pcVar3 == (char *)0x0) break;
          trim_trailing_whitespace(local_148);
          if (local_148[0] != '\0') {
            iVar1 = strcmp(local_148,"help");
            if (iVar1 == 0) {
              fputs(local_20,stdout);
            }
            else {
              iVar1 = strcmp(local_148,"exit");
              if (iVar1 == 0) goto LAB_0010262f;
              iVar1 = strcmp(local_148,"makeflag");
              if (iVar1 == 0) {
                if (licensed == 0) {
                  puts("makeflag is only available to registered copies of FlagFactory Pro");
                }
                else {
                  fputs(local_10,stdout);
                  if ((local_38 != 0) && (local_10[local_38 + -1] != '\n')) {
                    fputc(10,stdout);
                  }
                }
              }
              else {
                iVar1 = strcmp(local_148,"register");
                if (iVar1 == 0) {
                  if (licensed == 0) {
                    generate_circuit(local_8b8,local_738);
                    local_150 = 0;
                    local_28 = (void *)build_circuit_blob(local_8b8,local_738,debug_enabled,
                                                          &local_150);
                    if (local_28 == (void *)0x0) {
                      fwrite("Failed to build circuit data\n",1,0x1d,stderr);
                      goto LAB_0010262f;
                    }
                    local_158 = 0;
                    local_30 = (void *)base64_encode(local_28,local_150,&local_158);
                    free(local_28);
                    if (local_30 == (void *)0x0) {
                      fwrite("Failed to encode circuit data\n",1,0x1e,stderr);
                      goto LAB_0010262f;
                    }
                    fwrite("-----BEGIN REGISTRATION REQUEST-----\n",1,0x25,stdout);
                    print_wrapped_base64(local_30,local_158);
                    fwrite("-----END REGISTRATION REQUEST-----\n",1,0x23,stdout);
                    free(local_30);
                    fwrite("Enter registration key: ",1,0x18,stdout);
                    pcVar3 = fgets(local_148,0x100,stdin);
                    if (pcVar3 == (char *)0x0) {
                      fputc(10,stdout);
                      goto LAB_0010262f;
                    }
                    trim_trailing_whitespace(local_148);
                    iVar1 = parse_product_key(local_148,local_938);
                    if (iVar1 == 0) {
                      puts("Invalid key format");
                    }
                    else {
                      iVar1 = validate_key_bits(local_938,local_8b8,local_738);
                      if (iVar1 == 0) {
                        puts("Invalid key");
                      }
                      else {
                        licensed = 1;
                        puts("Registration accepted. Thank you for upgrading!");
                      }
                    }
                  }
                  else {
                    puts("This copy is already registered.");
                  }
                }
                else {
                  printf("Unknown command: %s\n",local_148);
                }
              }
            }
          }
        }
        fputc(10,stdout);
LAB_0010262f:
        free(local_18);
        free(local_10);
        fclose(urandom_fp);
        uVar4 = 0;
      }
    }
  }
  return uVar4;
}


// Function: _fini

void _fini(void)

{
  return;
}

