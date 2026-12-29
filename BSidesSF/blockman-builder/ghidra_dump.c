
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___0010cfa8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___0010cfa8)();
  }
  return iVar1;
}


// Function: FUN_00102020

void FUN_00102020(void)

{
  (*(code *)PTR_0010cff8)();
  return;
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_0010cfc8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001024f3) */
/* WARNING: Removing unreachable block (ram,0x001024ff) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00102534) */
/* WARNING: Removing unreachable block (ram,0x00102540) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_0010cfc0 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: player_glyph_for_health

undefined * player_glyph_for_health(int param_1)

{
  undefined *puVar1;
  
  if (param_1 < 3) {
    if (param_1 == 2) {
      puVar1 = &DAT_0010b0a8;
    }
    else if (param_1 == 1) {
      puVar1 = &DAT_0010b0b0;
    }
    else {
      puVar1 = &DAT_0010b0b8;
    }
  }
  else {
    puVar1 = &DAT_0010b0a0;
  }
  return puVar1;
}


// Function: entities_overlap

undefined4 entities_overlap(float *param_1,float *param_2)

{
  undefined4 uVar1;
  
  if ((((DAT_0010b5e4 + *param_2 <= *param_1) || (DAT_0010b5e4 + *param_1 <= *param_2)) ||
      (DAT_0010b5e4 + param_2[1] <= param_1[1])) || (DAT_0010b5e4 + param_1[1] <= param_2[1])) {
    uVar1 = 0;
  }
  else {
    uVar1 = 1;
  }
  return uVar1;
}


// Function: tile_name

char * tile_name(undefined1 param_1)

{
  char *pcVar1;
  
  switch(param_1) {
  case 0:
    pcVar1 = "Air";
    break;
  case 1:
    pcVar1 = "Ground";
    break;
  case 2:
    pcVar1 = "Platform";
    break;
  case 3:
    pcVar1 = "Stone";
    break;
  case 4:
    pcVar1 = "Brick";
    break;
  case 5:
    pcVar1 = "Question";
    break;
  case 6:
    pcVar1 = "Cloud";
    break;
  case 7:
    pcVar1 = "Tree";
    break;
  case 8:
    pcVar1 = "Flower";
    break;
  case 9:
    pcVar1 = "Flagpole";
    break;
  case 10:
    pcVar1 = "Flag";
    break;
  default:
    pcVar1 = "Unknown";
  }
  return pcVar1;
}


// Function: tile_glyph

wchar_t * tile_glyph(byte param_1)

{
  wchar_t *pwVar1;
  
  pwVar1 = error_glyph;
  if (param_1 < 0xb) {
    pwVar1 = tile_glyphs[(int)(uint)param_1];
  }
  return pwVar1;
}


// Function: draw_tile_at

void draw_tile_at(undefined4 param_1,undefined4 param_2,char param_3)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  
  if (param_3 == '\t') {
    cVar1 = has_colors();
    if (cVar1 == '\0') {
      wattr_on(stdscr,0x200000,0);
    }
    else {
      wattr_on(stdscr,0x200400,0);
    }
  }
  iVar2 = wmove(stdscr,param_1,param_2);
  if (iVar2 != -1) {
    uVar3 = tile_glyph(param_3);
    waddnwstr(stdscr,uVar3,0xffffffff);
  }
  if (param_3 == '\t') {
    cVar1 = has_colors();
    if (cVar1 == '\0') {
      wattr_off(stdscr,0x200000,0);
    }
    else {
      wattr_off(stdscr,0x200400,0);
    }
  }
  return;
}


// Function: draw_box

void draw_box(int param_1,int param_2,int param_3,int param_4)

{
  int iVar1;
  int local_10;
  int local_c;
  
  if ((1 < param_3) && (1 < param_4)) {
    iVar1 = wmove(stdscr,param_2,param_1);
    if (iVar1 != -1) {
      waddch(stdscr,acs_map._432_4_);
    }
    iVar1 = wmove(stdscr,param_2,param_3 + param_1 + -1);
    if (iVar1 != -1) {
      waddch(stdscr,acs_map._428_4_);
    }
    iVar1 = wmove(stdscr,param_4 + param_2 + -1,param_1);
    if (iVar1 != -1) {
      waddch(stdscr,acs_map._436_4_);
    }
    iVar1 = wmove(stdscr,param_4 + param_2 + -1,param_3 + param_1 + -1);
    if (iVar1 != -1) {
      waddch(stdscr,acs_map._424_4_);
    }
    for (local_c = 1; local_c < param_3 + -1; local_c = local_c + 1) {
      iVar1 = wmove(stdscr,param_2,param_1 + local_c);
      if (iVar1 != -1) {
        waddch(stdscr,acs_map._452_4_);
      }
      iVar1 = wmove(stdscr,param_4 + param_2 + -1,param_1 + local_c);
      if (iVar1 != -1) {
        waddch(stdscr,acs_map._452_4_);
      }
    }
    for (local_10 = 1; local_10 < param_4 + -1; local_10 = local_10 + 1) {
      iVar1 = wmove(stdscr,param_2 + local_10,param_1);
      if (iVar1 != -1) {
        waddch(stdscr,acs_map._480_4_);
      }
      iVar1 = wmove(stdscr,param_2 + local_10,param_3 + param_1 + -1);
      if (iVar1 != -1) {
        waddch(stdscr,acs_map._480_4_);
      }
    }
  }
  return;
}


// Function: get_entity_info

EntityInfo * get_entity_info(wchar_t param_1)

{
  ulong local_10;
  
  local_10 = 0;
  while( true ) {
    if (6 < local_10) {
      return (EntityInfo *)0x0;
    }
    if (param_1 == entity_infos[local_10].id) break;
    local_10 = local_10 + 1;
  }
  return entity_infos + local_10;
}


// Function: entity_name

char * entity_name(undefined4 param_1)

{
  long lVar1;
  char *pcVar2;
  
  lVar1 = get_entity_info(param_1);
  if (lVar1 == 0) {
    pcVar2 = "Unknown";
  }
  else {
    pcVar2 = *(char **)(lVar1 + 8);
  }
  return pcVar2;
}


// Function: entity_glyph

undefined * entity_glyph(undefined4 param_1)

{
  long lVar1;
  undefined *puVar2;
  
  lVar1 = get_entity_info(param_1);
  if (lVar1 == 0) {
    puVar2 = &DAT_0010b1b0;
  }
  else {
    puVar2 = *(undefined **)(lVar1 + 0x10);
  }
  return puVar2;
}


// Function: rand_range

float rand_range(float param_1,float param_2)

{
  int iVar1;
  
  iVar1 = rand();
  return (param_2 - param_1) * ((float)iVar1 / DAT_0010b5e8) + param_1;
}


// Function: has_entity_at

undefined8 has_entity_at(long param_1,int param_2,int param_3,int param_4)

{
  float fVar1;
  int local_c;
  
  local_c = 0;
  while( true ) {
    if (param_2 <= local_c) {
      return 0;
    }
    fVar1 = floorf(*(float *)(param_1 + (long)local_c * 0x2c));
    if ((param_3 == (int)fVar1) &&
       (fVar1 = floorf(*(float *)(param_1 + (long)local_c * 0x2c + 4)), param_4 == (int)fVar1))
    break;
    local_c = local_c + 1;
  }
  return 1;
}


// Function: spawn_mushroom

void spawn_mushroom(long param_1,int *param_2,float *param_3,wchar_t param_4,int param_5)

{
  char cVar1;
  float *pfVar2;
  float fVar3;
  
  if (((((L'\xffffffff' < param_4) && (param_4 < level_width)) && (-1 < param_5)) &&
      ((param_5 < 0x20 && (world[param_5][param_4] == '\0')))) &&
     ((cVar1 = has_entity_at(param_1,*param_2,param_4,param_5), cVar1 == '\0' &&
      ((((param_3 == (float *)0x0 || (fVar3 = floorf(*param_3), param_4 != (int)fVar3)) ||
        (fVar3 = floorf(param_3[1]), param_5 != (int)fVar3)) && (*param_2 < 0x20)))))) {
    pfVar2 = (float *)(param_1 + (long)*param_2 * 0x2c);
    if ((param_3 == (float *)0x0) || ((float)param_4 <= *param_3)) {
      fVar3 = 1.4013e-45;
    }
    else {
      fVar3 = -NAN;
    }
    *pfVar2 = (float)param_4;
    pfVar2[1] = (float)param_5;
    pfVar2[2] = 0.0;
    pfVar2[3] = 0.0;
    *(undefined1 *)(pfVar2 + 4) = 0;
    pfVar2[5] = 0.0;
    pfVar2[6] = fVar3;
    pfVar2[7] = 0.0;
    pfVar2[8] = 9.80909e-45;
    pfVar2[9] = (float)param_5;
    pfVar2[10] = 0.0;
    *param_2 = *param_2 + 1;
  }
  return;
}


// Function: sb_ensure

undefined8 sb_ensure(undefined8 *param_1,long param_2)

{
  undefined8 uVar1;
  void *pvVar2;
  ulong local_10;
  
  if ((ulong)param_1[2] < param_2 + param_1[1] + 1U) {
    if (param_1[2] == 0) {
      local_10 = 0x400;
    }
    else {
      local_10 = param_1[2] * 2;
    }
    for (; local_10 < param_2 + param_1[1] + 1U; local_10 = local_10 << 1) {
    }
    pvVar2 = realloc((void *)*param_1,local_10);
    if (pvVar2 == (void *)0x0) {
      uVar1 = 0;
    }
    else {
      *param_1 = pvVar2;
      param_1[2] = local_10;
      uVar1 = 1;
    }
  }
  else {
    uVar1 = 1;
  }
  return uVar1;
}


// Function: sb_append

bool sb_append(long *param_1,char *param_2)

{
  char cVar1;
  size_t __n;
  
  __n = strlen(param_2);
  cVar1 = sb_ensure(param_1,__n);
  if (cVar1 == '\x01') {
    memcpy((void *)(*param_1 + param_1[1]),param_2,__n);
    param_1[1] = param_1[1] + __n;
    *(undefined1 *)(param_1[1] + *param_1) = 0;
  }
  return cVar1 == '\x01';
}


// Function: sb_appendf

undefined8
sb_appendf(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
          undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8,long *param_9,
          char *param_10,undefined8 param_11,undefined8 param_12,undefined8 param_13,
          undefined8 param_14)

{
  char in_AL;
  char cVar1;
  undefined8 uVar2;
  undefined8 local_f0;
  undefined1 *local_e8;
  undefined1 *local_e0;
  undefined4 local_d8;
  undefined4 uStack_d4;
  undefined1 *local_d0;
  undefined1 *local_c8;
  int local_bc;
  undefined1 local_b8 [16];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_78;
  undefined8 local_68;
  undefined8 local_58;
  undefined8 local_48;
  undefined8 local_38;
  undefined8 local_28;
  undefined8 local_18;
  
  if (in_AL != '\0') {
    local_88 = param_1;
    local_78 = param_2;
    local_68 = param_3;
    local_58 = param_4;
    local_48 = param_5;
    local_38 = param_6;
    local_28 = param_7;
    local_18 = param_8;
  }
  local_d8 = 0x10;
  uStack_d4 = 0x30;
  local_e8 = &stack0x00000008;
  local_e0 = local_b8;
  local_f0 = 0x3000000010;
  local_d0 = local_e8;
  local_c8 = local_e0;
  local_a8 = param_11;
  local_a0 = param_12;
  local_98 = param_13;
  local_90 = param_14;
  local_bc = vsnprintf((char *)0x0,0,param_10,&local_f0);
  if (local_bc < 0) {
    uVar2 = 0;
  }
  else {
    cVar1 = sb_ensure(param_9,(long)local_bc);
    if (cVar1 == '\x01') {
      vsnprintf((char *)(*param_9 + param_9[1]),param_9[2] - param_9[1],param_10,&local_d8);
      param_9[1] = param_9[1] + (long)local_bc;
      uVar2 = 1;
    }
    else {
      uVar2 = 0;
    }
  }
  return uVar2;
}


// Function: base64_encode

void * base64_encode(long param_1,ulong param_2,long *param_3)

{
  long lVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  void *pvVar5;
  ulong uVar6;
  byte *pbVar7;
  char cVar8;
  long local_18;
  ulong local_10;
  
  pvVar5 = malloc(((param_2 + 2) / 3) * 4 + 1);
  if (pvVar5 == (void *)0x0) {
    pvVar5 = (void *)0x0;
  }
  else {
    local_10 = 0;
    local_18 = 0;
    while (local_10 < param_2) {
      uVar6 = param_2 - local_10;
      pbVar7 = (byte *)(local_10 + param_1);
      if (uVar6 < 2) {
        uVar4 = 0;
        local_10 = local_10 + 1;
      }
      else {
        uVar4 = (uint)*(byte *)(local_10 + 1 + param_1);
        local_10 = local_10 + 2;
      }
      if (uVar6 < 3) {
        uVar2 = 0;
      }
      else {
        uVar2 = (uint)*(byte *)(local_10 + param_1);
        local_10 = local_10 + 1;
      }
      uVar3 = (uint)*pbVar7 << 0x10;
      uVar4 = uVar4 << 8 | uVar3;
      *(char *)((long)pvVar5 + local_18) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[uVar3 >> 0x12];
      *(char *)((long)pvVar5 + local_18 + 1) =
           "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
           [(uVar4 & 0x3f000) >> 0xc];
      if (uVar6 < 2) {
        cVar8 = '=';
      }
      else {
        cVar8 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
                [(uVar4 | uVar2) >> 6 & 0x3f];
      }
      lVar1 = local_18 + 3;
      *(char *)(local_18 + 2 + (long)pvVar5) = cVar8;
      if (uVar6 < 3) {
        cVar8 = '=';
      }
      else {
        cVar8 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[uVar2 & 0x3f];
      }
      local_18 = local_18 + 4;
      *(char *)(lVar1 + (long)pvVar5) = cVar8;
    }
    *(undefined1 *)(local_18 + (long)pvVar5) = 0;
    if (param_3 != (long *)0x0) {
      *param_3 = local_18;
    }
  }
  return pvVar5;
}


// Function: set_default_keys

void set_default_keys(undefined4 *param_1)

{
  *param_1 = 0x61;
  param_1[1] = 100;
  param_1[2] = 0x77;
  param_1[3] = 0x73;
  param_1[4] = 0x71;
  param_1[5] = 99;
  param_1[6] = 0x65;
  param_1[7] = 100;
  param_1[8] = 0x6d;
  param_1[9] = 0x73;
  param_1[10] = 0x77;
  return;
}


// Function: clear_world

void clear_world(void)

{
  int local_10;
  int local_c;
  
  for (local_c = 0; local_c < 0x20; local_c = local_c + 1) {
    for (local_10 = 0; local_10 < 0x200; local_10 = local_10 + 1) {
      world[local_c][local_10] = '\0';
    }
  }
  level_width = L'Ȁ';
  return;
}


// Function: base64_decode

void * base64_decode(byte *param_1,long *param_2)

{
  size_t sVar1;
  ushort **ppuVar2;
  long lVar3;
  int local_468 [4];
  int aiStack_458 [256];
  int local_58;
  int local_54;
  int local_50;
  int local_4c;
  int local_48;
  byte local_41;
  void *local_40;
  size_t local_38;
  byte *local_30;
  int local_24;
  long local_20;
  int local_18;
  int local_14;
  int local_10;
  int local_c;
  
  for (local_c = 0; local_c < 0x100; local_c = local_c + 1) {
    aiStack_458[local_c] = -1;
  }
  for (local_10 = 0x41; local_10 < 0x5b; local_10 = local_10 + 1) {
    aiStack_458[local_10] = local_10 + -0x41;
  }
  for (local_14 = 0x61; local_14 < 0x7b; local_14 = local_14 + 1) {
    aiStack_458[local_14] = local_14 + -0x47;
  }
  for (local_18 = 0x30; local_18 < 0x3a; local_18 = local_18 + 1) {
    aiStack_458[local_18] = local_18 + 4;
  }
  aiStack_458[0x2b] = 0x3e;
  aiStack_458[0x2f] = 0x3f;
  sVar1 = strlen((char *)param_1);
  local_38 = (sVar1 * 3 >> 2) + 4;
  local_40 = malloc(local_38);
  if (local_40 == (void *)0x0) {
    local_40 = (void *)0x0;
  }
  else {
    local_20 = 0;
    local_24 = 0;
    for (local_30 = param_1; *local_30 != 0; local_30 = local_30 + 1) {
      local_41 = *local_30;
      ppuVar2 = __ctype_b_loc();
      if (((*ppuVar2)[local_41] & 0x2000) == 0) {
        if (local_41 == 0x3d) {
          lVar3 = (long)local_24;
          local_24 = local_24 + 1;
          local_468[lVar3] = -2;
        }
        else {
          local_48 = aiStack_458[(int)(uint)local_41];
          if (local_48 < 0) goto LAB_0010360b;
          lVar3 = (long)local_24;
          local_24 = local_24 + 1;
          local_468[lVar3] = local_48;
        }
        if (local_24 == 4) {
          local_4c = local_468[0];
          local_50 = local_468[1];
          local_54 = local_468[2];
          local_58 = local_468[3];
          if ((local_468[0] < 0) || (local_468[1] < 0)) break;
          *(byte *)(local_20 + (long)local_40) =
               (byte)(local_468[0] << 2) | (byte)(local_468[1] >> 4);
          lVar3 = local_20 + 1;
          if (-1 < local_468[2]) {
            *(byte *)(local_20 + 1 + (long)local_40) =
                 (byte)(local_468[1] << 4) | (byte)(local_468[2] >> 2);
            lVar3 = local_20 + 2;
            if (-1 < local_468[3]) {
              *(byte *)(local_20 + 2 + (long)local_40) =
                   (byte)(local_468[2] << 6) | (byte)local_468[3];
              lVar3 = local_20 + 3;
            }
          }
          local_20 = lVar3;
          local_24 = 0;
        }
      }
LAB_0010360b:
    }
    if (param_2 != (long *)0x0) {
      *param_2 = local_20;
    }
  }
  return local_40;
}


// Function: zlib_inflate_all

void * zlib_inflate_all(undefined8 param_1,undefined4 param_2,ulong *param_3)

{
  int iVar1;
  undefined8 local_a8;
  undefined4 local_a0;
  long local_90;
  int local_88;
  ulong local_80;
  void *local_30;
  size_t local_28;
  int local_1c;
  void *local_18;
  ulong local_10;
  
  memset(&local_a8,0,0x70);
  iVar1 = inflateInit_(&local_a8,"1.2.13",0x70);
  if (iVar1 == 0) {
    local_10 = 0x1000;
    local_18 = malloc(0x1000);
    if (local_18 == (void *)0x0) {
      inflateEnd(&local_a8);
      local_18 = (void *)0x0;
    }
    else {
      local_1c = 0;
      local_a8 = param_1;
      local_a0 = param_2;
      while (local_1c == 0) {
        if (local_10 <= local_80) {
          local_28 = local_10 * 2;
          local_30 = realloc(local_18,local_28);
          if (local_30 == (void *)0x0) {
            free(local_18);
            inflateEnd(&local_a8);
            return (void *)0x0;
          }
          local_10 = local_28;
          local_18 = local_30;
        }
        local_90 = (long)local_18 + local_80;
        local_88 = (int)local_10 - (int)local_80;
        local_1c = inflate(&local_a8,0);
      }
      if (local_1c == 1) {
        if (param_3 != (ulong *)0x0) {
          *param_3 = local_80;
        }
        inflateEnd(&local_a8);
      }
      else {
        free(local_18);
        inflateEnd(&local_a8);
        local_18 = (void *)0x0;
      }
    }
  }
  else {
    local_18 = (void *)0x0;
  }
  return local_18;
}


// Function: load_level_from_text

undefined8 load_level_from_text(char *param_1)

{
  wchar_t wVar1;
  int iVar2;
  undefined8 uVar3;
  long lVar4;
  wchar_t wVar5;
  long local_78;
  long local_70;
  long local_68;
  long local_60;
  uint8_t local_55;
  int local_54;
  int local_50;
  wchar_t local_4c;
  char *local_48;
  int local_40;
  int local_3c;
  int local_38;
  int local_34;
  int local_30;
  wchar_t local_2c;
  int local_28;
  int local_24;
  int local_20;
  wchar_t local_1c;
  char *local_18;
  char local_9;
  
  local_9 = '\x01';
  local_48 = (char *)0x0;
  local_18 = strtok_r(param_1,"\n",&local_48);
  if (local_18 == (char *)0x0) {
    uVar3 = 0;
  }
  else {
    iVar2 = strcmp(local_18,"clear");
    if (iVar2 == 0) {
      local_9 = '\x01';
      local_18 = strtok_r((char *)0x0,"\n",&local_48);
    }
    else {
      iVar2 = strcmp(local_18,"patch");
      if (iVar2 == 0) {
        local_9 = '\0';
        local_18 = strtok_r((char *)0x0,"\n",&local_48);
      }
    }
    if (local_18 == (char *)0x0) {
      uVar3 = 0;
    }
    else {
      if (local_9 != '\0') {
        clear_world();
        level_player_x = DAT_0010b5ec;
        level_player_y = DAT_0010b5f0;
        level_width = L'Ȁ';
      }
      level_entity_count = L'\0';
      local_1c = atoi(local_18);
      if (local_1c < L'@') {
        local_1c = L'@';
      }
      else if (L'Ȁ' < local_1c) {
        local_1c = L'Ȁ';
      }
      level_width = local_1c;
      local_18 = strtok_r((char *)0x0,"\n",&local_48);
      if (local_18 == (char *)0x0) {
        uVar3 = 0;
      }
      else {
        local_30 = atoi(local_18);
        for (local_20 = 0; local_20 < local_30; local_20 = local_20 + 1) {
          local_18 = strtok_r((char *)0x0,"\n",&local_48);
          if (local_18 == (char *)0x0) {
            return 0;
          }
          local_4c = L'\0';
          local_50 = 0;
          local_54 = 0;
          iVar2 = __isoc99_sscanf(local_18,"%d,%d,%d",&local_4c,&local_50,&local_54);
          wVar1 = level_entity_count;
          if (iVar2 == 3) {
            if (local_4c == L'\0') {
              level_player_x = (float)local_50;
              level_player_y = (float)local_54;
            }
            else if (level_entity_count < L' ') {
              if ((level_entity_count + L'\x01' & 1U) == 0) {
                wVar5 = L'\x01';
              }
              else {
                wVar5 = L'\xffffffff';
              }
              lVar4 = (long)level_entity_count;
              level_entity_count = level_entity_count + L'\x01';
              level_entities[lVar4].x = (float)local_50;
              level_entities[wVar1].y = (float)local_54;
              level_entities[wVar1].vx = 0.0;
              level_entities[wVar1].vy = 0.0;
              level_entities[wVar1].on_ground = false;
              level_entities[wVar1].health = L'\0';
              level_entities[wVar1].dir = wVar5;
              level_entities[wVar1].hurt_timer = 0.0;
              level_entities[wVar1].type = local_4c;
              level_entities[wVar1].anchor_y = (float)local_54;
              level_entities[wVar1].ai_timer = 0.0;
            }
          }
        }
        local_18 = strtok_r((char *)0x0,"\n",&local_48);
        if (local_18 == (char *)0x0) {
          uVar3 = 0;
        }
        else {
          local_34 = atoi(local_18);
          for (local_24 = 0; local_24 < local_34; local_24 = local_24 + 1) {
            local_18 = strtok_r((char *)0x0,"\n",&local_48);
            if (local_18 == (char *)0x0) {
              return 0;
            }
            local_55 = '\0';
            local_60 = 0;
            local_68 = 0;
            local_70 = 0;
            local_78 = 0;
            local_38 = __isoc99_sscanf(local_18,"%hhd,%ld,%ld,%ld,%ld",&local_55,&local_60,&local_68
                                       ,&local_70,&local_78);
            if (local_38 == 3) {
              if ((local_60 < level_width) && (local_68 < 0x20)) {
                world[local_68][local_60] = local_55;
              }
            }
            else if (local_38 == 5) {
              if (local_70 < local_60) {
                local_3c = (int)local_60;
                local_60 = local_70;
                local_70 = (long)local_3c;
              }
              if (local_78 < local_68) {
                local_40 = (int)local_68;
                local_68 = local_78;
                local_78 = (long)local_40;
              }
              for (local_28 = (int)local_68; local_28 <= local_78; local_28 = local_28 + 1) {
                if ((-1 < local_28) && (local_28 < 0x20)) {
                  for (local_2c = (wchar_t)local_60; local_2c <= local_70;
                      local_2c = local_2c + L'\x01') {
                    if ((L'\xffffffff' < local_2c) && (local_2c < level_width)) {
                      world[local_28][local_2c] = local_55;
                    }
                  }
                }
              }
            }
          }
          uVar3 = 1;
        }
      }
    }
  }
  return uVar3;
}


// Function: load_level_from_base64_file

undefined1 load_level_from_base64_file(char *param_1)

{
  int iVar1;
  size_t local_58;
  undefined8 local_50;
  undefined1 local_41;
  void *local_40;
  void *local_38;
  void *local_30;
  size_t local_28;
  void *local_20;
  size_t local_18;
  FILE *local_10;
  
  local_10 = fopen(param_1,"rb");
  if (local_10 == (FILE *)0x0) {
    local_41 = 0;
  }
  else {
    iVar1 = fseek(local_10,0,2);
    if (iVar1 == 0) {
      local_18 = ftell(local_10);
      if ((long)local_18 < 0) {
        fclose(local_10);
        local_41 = 0;
      }
      else {
        rewind(local_10);
        local_20 = malloc(local_18 + 1);
        if (local_20 == (void *)0x0) {
          fclose(local_10);
          local_41 = 0;
        }
        else {
          local_28 = fread(local_20,1,local_18,local_10);
          fclose(local_10);
          *(undefined1 *)(local_28 + (long)local_20) = 0;
          local_50 = 0;
          local_30 = (void *)base64_decode(local_20,&local_50);
          free(local_20);
          if (local_30 == (void *)0x0) {
            local_41 = 0;
          }
          else {
            local_58 = 0;
            local_38 = (void *)zlib_inflate_all(local_30,local_50,&local_58);
            free(local_30);
            if (local_38 == (void *)0x0) {
              local_41 = 0;
            }
            else {
              local_40 = malloc(local_58 + 1);
              if (local_40 == (void *)0x0) {
                free(local_38);
                local_41 = 0;
              }
              else {
                memcpy(local_40,local_38,local_58);
                *(undefined1 *)((long)local_40 + local_58) = 0;
                free(local_38);
                local_41 = load_level_from_text(local_40);
                free(local_40);
              }
            }
          }
        }
      }
    }
    else {
      fclose(local_10);
      local_41 = 0;
    }
  }
  return local_41;
}


// Function: show_level_export

void show_level_export(void)

{
  char cVar1;
  int iVar2;
  uint8_t *puVar3;
  uint8_t uVar4;
  float fVar5;
  float fVar6;
  undefined8 local_40b8;
  size_t local_40b0;
  char acStack_40a8 [16384];
  undefined1 local_a8 [16];
  undefined8 local_98;
  uint8_t local_81;
  undefined1 *local_80;
  void *local_78;
  void *local_70;
  void *local_68;
  int local_60;
  wchar_t local_5c;
  Entity *local_58;
  int local_4c;
  int local_48;
  int local_44;
  int local_40;
  char local_39;
  int local_38;
  int local_34;
  wchar_t local_30;
  int local_2c;
  int local_28;
  wchar_t local_24;
  int local_20;
  wchar_t local_1c;
  
  local_58 = level_entities;
  local_5c = level_entity_count;
  werase(stdscr);
  scrollok(stdscr,1);
  local_a8 = (undefined1  [16])0x0;
  local_98 = 0;
  cVar1 = sb_appendf(local_a8,"clear\n");
  if (((cVar1 == '\x01') &&
      (cVar1 = sb_appendf(local_a8,&DAT_0010b1f5,level_width), cVar1 == '\x01')) &&
     (cVar1 = sb_appendf(local_a8,&DAT_0010b1f5,local_5c), cVar1 == '\x01')) {
    for (local_1c = L'\0'; local_1c < local_5c; local_1c = local_1c + L'\x01') {
      fVar5 = floorf(local_58[local_1c].y);
      fVar6 = floorf(local_58[local_1c].x);
      sb_appendf(local_a8,"%d,%d,%d\n",local_58[local_1c].type,(int)fVar6,(int)fVar5);
    }
    for (local_20 = 0; local_20 < 0x20; local_20 = local_20 + 1) {
      for (local_24 = L'\0'; local_24 < level_width; local_24 = local_24 + L'\x01') {
        acStack_40a8[(long)local_24 + (long)local_20 * 0x200] = '\0';
      }
    }
    local_60 = level_width << 5;
    local_68 = malloc((long)local_60 * 0x18);
    local_28 = 0;
    for (local_2c = 0; local_2c < 0x20; local_2c = local_2c + 1) {
      for (local_30 = L'\0'; local_30 < level_width; local_30 = local_30 + L'\x01') {
        if (acStack_40a8[(long)local_30 + (long)local_2c * 0x200] == '\0') {
          local_81 = world[local_2c][local_30];
          if (local_81 == '\0') {
            acStack_40a8[(long)local_30 + (long)local_2c * 0x200] = '\x01';
          }
          else {
            local_34 = 0;
            while (((local_30 + local_34 < level_width &&
                    (acStack_40a8[(long)(local_34 + local_30) + (long)local_2c * 0x200] == '\0')) &&
                   (local_81 == world[local_2c][local_34 + local_30]))) {
              local_34 = local_34 + 1;
            }
            local_38 = 1;
            local_39 = '\x01';
            while ((local_38 + local_2c < 0x20 && (local_39 != '\0'))) {
              for (local_40 = 0; local_40 < local_34; local_40 = local_40 + 1) {
                if ((acStack_40a8[(long)(local_40 + local_30) + (long)(local_2c + local_38) * 0x200]
                     != '\0') || (local_81 != world[local_38 + local_2c][local_40 + local_30])) {
                  local_39 = '\0';
                  break;
                }
              }
              if (local_39 != '\0') {
                local_38 = local_38 + 1;
              }
            }
            for (local_44 = 0; local_44 < local_38; local_44 = local_44 + 1) {
              for (local_48 = 0; local_48 < local_34; local_48 = local_48 + 1) {
                acStack_40a8[(long)(local_48 + local_30) + (long)(local_2c + local_44) * 0x200] =
                     '\x01';
              }
            }
            if (local_28 < local_60) {
              puVar3 = (uint8_t *)((long)local_68 + (long)local_28 * 0x18);
              if ((local_34 < 2) && (local_38 < 2)) {
                uVar4 = '\0';
              }
              else {
                uVar4 = '\x01';
              }
              *puVar3 = local_81;
              *(wchar_t *)(puVar3 + 4) = local_30;
              *(int *)(puVar3 + 8) = local_2c;
              *(wchar_t *)(puVar3 + 0xc) = local_34 + local_30 + -1;
              *(int *)(puVar3 + 0x10) = local_38 + local_2c + -1;
              puVar3[0x14] = uVar4;
              local_28 = local_28 + 1;
            }
          }
        }
      }
    }
    sb_appendf(local_a8,&DAT_0010b1f5,local_28);
    for (local_4c = 0; local_4c < local_28; local_4c = local_4c + 1) {
      local_80 = (undefined1 *)((long)local_68 + (long)local_4c * 0x18);
      if (local_80[0x14] == '\0') {
        sb_appendf(local_a8,"%d,%d,%d\n",*local_80,*(undefined4 *)(local_80 + 4),
                   *(undefined4 *)(local_80 + 8));
      }
      else {
        sb_appendf(local_a8,"%d,%d,%d,%d,%d\n",*local_80,*(undefined4 *)(local_80 + 4),
                   *(undefined4 *)(local_80 + 8),*(undefined4 *)(local_80 + 0xc),
                   *(undefined4 *)(local_80 + 0x10));
      }
    }
    free(local_68);
    local_40b0 = compressBound(local_a8._8_8_);
    local_70 = malloc(local_40b0);
    if (local_70 == (void *)0x0) {
      free((void *)local_a8._0_8_);
    }
    else {
      iVar2 = compress2(local_70,&local_40b0,local_a8._0_8_,local_a8._8_8_,9);
      if (iVar2 == 0) {
        local_40b8 = 0;
        local_78 = (void *)base64_encode(local_70,local_40b0,&local_40b8);
        free(local_70);
        free((void *)local_a8._0_8_);
        if (local_78 != (void *)0x0) {
          printw(&DAT_0010b213,local_78);
          free(local_78);
          printw("\nPress any key to return...");
          wrefresh(stdscr);
          nodelay(stdscr,0);
          wgetch(stdscr);
          nodelay(stdscr,1);
          scrollok(stdscr,0);
        }
      }
      else {
        free(local_70);
        free((void *)local_a8._0_8_);
      }
    }
  }
  return;
}


// Function: show_level_import

void show_level_import(void)

{
  int iVar1;
  undefined *puVar2;
  size_t local_258;
  undefined8 local_250;
  char local_248 [512];
  undefined1 local_48 [16];
  undefined8 local_38;
  void *local_28;
  void *local_20;
  void *local_18;
  int local_c;
  
  werase(stdscr);
  scrollok(stdscr,1);
  mvprintw(1,2,"Paste base64 level data. End with an empty line.");
  wrefresh(stdscr);
  local_48 = (undefined1  [16])0x0;
  local_38 = 0;
  nodelay(stdscr,0);
  echo();
  curs_set(1);
  local_c = 3;
  while( true ) {
    wmove(stdscr,local_c,2);
    wclrtoeol(stdscr);
    iVar1 = wgetnstr(stdscr,local_248,0x1ff);
    if ((iVar1 == -1) || (local_248[0] == '\0')) break;
    sb_append(local_48,local_248);
    local_c = local_c + 1;
  }
  noecho();
  curs_set(0);
  nodelay(stdscr,1);
  local_250 = 0;
  puVar2 = (undefined *)local_48._0_8_;
  if ((undefined *)local_48._0_8_ == (undefined *)0x0) {
    puVar2 = &DAT_0010b269;
  }
  local_18 = (void *)base64_decode(puVar2,&local_250);
  free((void *)local_48._0_8_);
  if (local_18 != (void *)0x0) {
    local_258 = 0;
    local_20 = (void *)zlib_inflate_all(local_18,local_250,&local_258);
    free(local_18);
    if (local_20 != (void *)0x0) {
      local_28 = malloc(local_258 + 1);
      if (local_28 == (void *)0x0) {
        free(local_20);
      }
      else {
        memcpy(local_28,local_20,local_258);
        *(undefined1 *)((long)local_28 + local_258) = 0;
        free(local_20);
        werase(stdscr);
        wmove(stdscr,0,0);
        wrefresh(stdscr);
        load_level_from_text(local_28);
        free(local_28);
      }
    }
  }
  return;
}


// Function: parse_key_line

undefined8 parse_key_line(byte *param_1,char *param_2,wint_t *param_3)

{
  int iVar1;
  wint_t wVar2;
  ushort **ppuVar3;
  undefined8 uVar4;
  ulong uVar5;
  size_t __n;
  byte *local_48;
  wchar_t local_3c;
  mbstate_t local_38 [2];
  byte *local_28;
  size_t local_20;
  size_t local_18;
  byte *local_10;
  
  local_18 = strlen(param_2);
  local_10 = param_1;
  while (ppuVar3 = __ctype_b_loc(), ((*ppuVar3)[*local_10] & 0x2000) != 0) {
    local_10 = local_10 + 1;
  }
  iVar1 = strncmp((char *)local_10,param_2,local_18);
  if (iVar1 == 0) {
    local_10 = local_10 + local_18;
    while (ppuVar3 = __ctype_b_loc(), ((*ppuVar3)[*local_10] & 0x2000) != 0) {
      local_10 = local_10 + 1;
    }
    if (*local_10 == 0x3d) {
      do {
        local_10 = local_10 + 1;
        ppuVar3 = __ctype_b_loc();
      } while (((*ppuVar3)[*local_10] & 0x2000) != 0);
      if (((*local_10 == 0) || (*local_10 == 10)) || (*local_10 == 0xd)) {
        uVar4 = 0;
      }
      else {
        iVar1 = strncmp((char *)local_10,"KEY_LEFT",8);
        if (iVar1 == 0) {
          *param_3 = 0x104;
          uVar4 = 1;
        }
        else {
          iVar1 = strncmp((char *)local_10,"KEY_RIGHT",9);
          if (iVar1 == 0) {
            *param_3 = 0x105;
            uVar4 = 1;
          }
          else {
            iVar1 = strncmp((char *)local_10,"KEY_UP",6);
            if (iVar1 == 0) {
              *param_3 = 0x103;
              uVar4 = 1;
            }
            else {
              iVar1 = strncmp((char *)local_10,"KEY_DOWN",8);
              if (iVar1 == 0) {
                *param_3 = 0x102;
                uVar4 = 1;
              }
              else if (((*local_10 == 0x30) && ((local_10[1] == 0x78 || (local_10[1] == 0x58)))) ||
                      ((*local_10 == 0x55 && (local_10[1] == 0x2b)))) {
                local_48 = (byte *)0x0;
                local_28 = local_10 + 2;
                uVar5 = strtoul((char *)local_28,(char **)&local_48,0x10);
                if (local_28 == local_48) {
                  uVar4 = 0;
                }
                else {
                  *param_3 = (wint_t)uVar5;
                  uVar4 = 1;
                }
              }
              else {
                memset(local_38,0,8);
                local_3c = L'\0';
                __n = __ctype_get_mb_cur_max();
                local_20 = mbrtowc(&local_3c,(char *)local_10,__n,local_38);
                if (((local_20 == 0xffffffffffffffff) || (local_20 == 0xfffffffffffffffe)) ||
                   (local_20 == 0)) {
                  uVar4 = 0;
                }
                else {
                  wVar2 = towlower(local_3c);
                  *param_3 = wVar2;
                  uVar4 = 1;
                }
              }
            }
          }
        }
      }
    }
    else {
      uVar4 = 0;
    }
  }
  else {
    uVar4 = 0;
  }
  return uVar4;
}


// Function: load_key_bindings

undefined8 load_key_bindings(char *param_1,long param_2)

{
  undefined8 uVar1;
  ushort **ppuVar2;
  char *pcVar3;
  byte local_98 [128];
  FILE *local_18;
  byte *local_10;
  
  local_18 = fopen(param_1,"r");
  if (local_18 == (FILE *)0x0) {
    uVar1 = 0;
  }
  else {
    while( true ) {
      pcVar3 = fgets((char *)local_98,0x80,local_18);
      if (pcVar3 == (char *)0x0) break;
      local_10 = local_98;
      while( true ) {
        ppuVar2 = __ctype_b_loc();
        if (((*ppuVar2)[*local_10] & 0x2000) == 0) break;
        local_10 = local_10 + 1;
      }
      if (((*local_10 != 0x23) && (*local_10 != 0)) && (*local_10 != 10)) {
        parse_key_line(local_10,&DAT_0010b28f,param_2);
        parse_key_line(local_10,"right",param_2 + 4);
        parse_key_line(local_10,&DAT_0010b29a,param_2 + 8);
        parse_key_line(local_10,&DAT_0010b29d,param_2 + 0xc);
        parse_key_line(local_10,&DAT_0010b2a2,param_2 + 0x10);
        parse_key_line(local_10,"clear",param_2 + 0x14);
        parse_key_line(local_10,&DAT_0010b2a7,param_2 + 0x18);
        parse_key_line(local_10,"delete",param_2 + 0x1c);
        parse_key_line(local_10,"modify",param_2 + 0x20);
        parse_key_line(local_10,&DAT_0010b2ba,param_2 + 0x24);
        parse_key_line(local_10,"width",param_2 + 0x28);
      }
    }
    fclose(local_18);
    uVar1 = 1;
  }
  return uVar1;
}


// Function: is_solid_tile

undefined4 is_solid_tile(wchar_t param_1,int param_2)

{
  uint8_t uVar1;
  undefined4 uVar2;
  
  if ((((param_1 < L'\0') || (level_width <= param_1)) || (param_2 < 0)) || (0x1f < param_2)) {
    uVar2 = 1;
  }
  else {
    uVar1 = world[param_2][param_1];
    if (((uVar1 == '\x01') || (uVar1 == '\x02')) ||
       ((uVar1 == '\x03' || ((uVar1 == '\x04' || (uVar1 == '\x05')))))) {
      uVar2 = 1;
    }
    else {
      uVar2 = 0;
    }
  }
  return uVar2;
}


// Function: is_goal_tile

undefined4 is_goal_tile(wchar_t param_1,int param_2)

{
  undefined4 uVar1;
  
  if ((((param_1 < L'\0') || (level_width <= param_1)) || (param_2 < 0)) || (0x1f < param_2)) {
    uVar1 = 0;
  }
  else if ((world[param_2][param_1] == '\t') || (world[param_2][param_1] == '\n')) {
    uVar1 = 1;
  }
  else {
    uVar1 = 0;
  }
  return uVar1;
}


// Function: move_entity_no_gravity

void move_entity_no_gravity(float param_1,float *param_2)

{
  char cVar1;
  int iVar2;
  float fVar3;
  float fVar4;
  float local_10;
  float local_c;
  
  local_c = param_2[2] * param_1 + *param_2;
  local_10 = param_2[3] * param_1 + param_2[1];
  if (param_2[2] <= 0.0) {
    if (param_2[2] < 0.0) {
      fVar3 = floorf(local_c);
      iVar2 = (int)fVar3;
      fVar3 = floorf(param_2[1]);
      fVar4 = floorf(param_2[1] + DAT_0010b5f4);
      cVar1 = is_solid_tile(iVar2,(int)fVar3);
      if (cVar1 == '\0') {
        cVar1 = is_solid_tile(iVar2,(int)fVar4);
        if (cVar1 == '\0') goto LAB_00105257;
      }
      local_c = DAT_0010b5e4 + (float)iVar2;
      param_2[2] = 0.0;
    }
  }
  else {
    fVar3 = floorf(local_c + DAT_0010b5f4);
    iVar2 = (int)fVar3;
    fVar3 = floorf(param_2[1]);
    fVar4 = floorf(param_2[1] + DAT_0010b5f4);
    cVar1 = is_solid_tile(iVar2,(int)fVar3);
    if (cVar1 == '\0') {
      cVar1 = is_solid_tile(iVar2,(int)fVar4);
      if (cVar1 == '\0') goto LAB_00105257;
    }
    local_c = (float)iVar2 - DAT_0010b5e4;
    param_2[2] = 0.0;
  }
LAB_00105257:
  *(undefined1 *)(param_2 + 4) = 0;
  if (param_2[3] <= 0.0) {
    if (param_2[3] < 0.0) {
      fVar3 = floorf(local_10);
      iVar2 = (int)fVar3;
      fVar3 = floorf(local_c);
      fVar4 = floorf(local_c + DAT_0010b5f4);
      cVar1 = is_solid_tile((int)fVar3,iVar2);
      if (cVar1 == '\0') {
        cVar1 = is_solid_tile((int)fVar4,iVar2);
        if (cVar1 == '\0') goto LAB_001053d6;
      }
      local_10 = DAT_0010b5e4 + (float)iVar2;
      param_2[3] = 0.0;
    }
  }
  else {
    fVar3 = floorf(local_10 + DAT_0010b5f4);
    iVar2 = (int)fVar3;
    fVar3 = floorf(local_c);
    fVar4 = floorf(local_c + DAT_0010b5f4);
    cVar1 = is_solid_tile((int)fVar3,iVar2);
    if (cVar1 == '\0') {
      cVar1 = is_solid_tile((int)fVar4,iVar2);
      if (cVar1 == '\0') goto LAB_001053d6;
    }
    local_10 = (float)iVar2 - DAT_0010b5e4;
    param_2[3] = 0.0;
  }
LAB_001053d6:
  fVar3 = fminf(local_c,(float)level_width - DAT_0010b5e4);
  fVar3 = fmaxf(fVar3,0.0);
  *param_2 = fVar3;
  fVar3 = fminf(local_10,DAT_0010b5f8);
  fVar3 = fmaxf(fVar3,0.0);
  param_2[1] = fVar3;
  return;
}


// Function: apply_block_interaction

void apply_block_interaction(wchar_t param_1,int param_2,char param_3)

{
  if ((((L'\xffffffff' < param_1) && (param_1 < level_width)) && (-1 < param_2)) && (param_2 < 0x20)
     ) {
    if (world[param_2][param_1] == '\x04') {
      world[param_2][param_1] = '\0';
    }
    else if (((world[param_2][param_1] == '\x05') &&
             (world[param_2][param_1] = '\x02', param_3 != '\0')) &&
            ((0 < param_2 && (spawn_mushroom_request != true)))) {
      spawn_mushroom_request = true;
      spawn_mushroom_y = param_2 + L'\xffffffff';
      spawn_mushroom_x = param_1;
    }
  }
  return;
}


// Function: move_entity

void move_entity(float param_1,float *param_2,char param_3)

{
  char cVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  float fVar5;
  float fVar6;
  float local_10;
  float local_c;
  
  local_c = param_2[2] * param_1 + *param_2;
  local_10 = param_2[3] * param_1 + param_2[1];
  if (param_2[3] < DAT_0010b5fc) {
    param_2[3] = DAT_0010b5f0 * param_1 + param_2[3];
  }
  if (param_2[2] <= 0.0) {
    if (param_2[2] < 0.0) {
      fVar5 = floorf(local_c);
      iVar2 = (int)fVar5;
      fVar5 = floorf(param_2[1]);
      fVar6 = floorf(param_2[1] + DAT_0010b5f4);
      cVar1 = is_solid_tile(iVar2,(int)fVar5);
      if (cVar1 == '\0') {
        cVar1 = is_solid_tile(iVar2,(int)fVar6);
        if (cVar1 == '\0') goto LAB_00105755;
      }
      local_c = DAT_0010b5e4 + (float)iVar2;
      param_2[2] = 0.0;
    }
  }
  else {
    fVar5 = floorf(local_c + DAT_0010b5f4);
    iVar2 = (int)fVar5;
    fVar5 = floorf(param_2[1]);
    fVar6 = floorf(param_2[1] + DAT_0010b5f4);
    cVar1 = is_solid_tile(iVar2,(int)fVar5);
    if (cVar1 == '\0') {
      cVar1 = is_solid_tile(iVar2,(int)fVar6);
      if (cVar1 == '\0') goto LAB_00105755;
    }
    local_c = (float)iVar2 - DAT_0010b5e4;
    param_2[2] = 0.0;
  }
LAB_00105755:
  *(undefined1 *)(param_2 + 4) = 0;
  if (param_2[3] <= 0.0) {
    if (param_2[3] < 0.0) {
      fVar5 = floorf(local_10);
      iVar2 = (int)fVar5;
      fVar5 = floorf(local_c);
      iVar3 = (int)fVar5;
      fVar5 = floorf(local_c + DAT_0010b5f4);
      iVar4 = (int)fVar5;
      cVar1 = is_solid_tile(iVar3,iVar2);
      if (cVar1 == '\0') {
        cVar1 = is_solid_tile(iVar4,iVar2);
        if (cVar1 == '\0') goto LAB_00105930;
      }
      if (param_3 != '\0') {
        cVar1 = is_solid_tile(iVar3,iVar2);
        if (cVar1 != '\0') {
          apply_block_interaction(iVar3,iVar2,1);
        }
        cVar1 = is_solid_tile(iVar4,iVar2);
        if (cVar1 != '\0') {
          apply_block_interaction(iVar4,iVar2,1);
        }
      }
      local_10 = DAT_0010b5e4 + (float)iVar2;
      param_2[3] = 0.0;
    }
  }
  else {
    fVar5 = floorf(local_10 + DAT_0010b5f4);
    iVar2 = (int)fVar5;
    fVar5 = floorf(local_c);
    fVar6 = floorf(local_c + DAT_0010b5f4);
    cVar1 = is_solid_tile((int)fVar5,iVar2);
    if (cVar1 == '\0') {
      cVar1 = is_solid_tile((int)fVar6,iVar2);
      if (cVar1 == '\0') goto LAB_00105930;
    }
    local_10 = (float)iVar2 - DAT_0010b5e4;
    param_2[3] = 0.0;
    *(undefined1 *)(param_2 + 4) = 1;
  }
LAB_00105930:
  fVar5 = fminf(local_c,(float)level_width - DAT_0010b5e4);
  fVar5 = fmaxf(fVar5,0.0);
  *param_2 = fVar5;
  fVar5 = fminf(local_10,DAT_0010b5f8);
  fVar5 = fmaxf(fVar5,0.0);
  param_2[1] = fVar5;
  return;
}


// Function: update_entity

void update_entity(float param_1,float *param_2,float *param_3)

{
  float fVar1;
  float fVar2;
  uint uVar3;
  char cVar4;
  float fVar5;
  float fVar6;
  
  uVar3 = DAT_0010b60c;
  fVar2 = DAT_0010b608;
  fVar1 = DAT_0010b604;
  fVar5 = DAT_0010b5ec;
  fVar6 = param_2[8];
  if (fVar6 == 9.80909e-45) {
    if (param_3 != (float *)0x0) {
      if (*param_2 <= *param_3) {
        fVar6 = 1.4013e-45;
      }
      else {
        fVar6 = -NAN;
      }
      param_2[6] = fVar6;
    }
    param_2[2] = (float)(int)param_2[6] * fVar5;
    move_entity(param_1,param_2,0);
    return;
  }
  if ((int)fVar6 < 8) {
    if (fVar6 == 5.60519e-45) {
      fVar6 = DAT_0010b5f4;
      if ((int)param_2[6] < 1) {
        fVar6 = 0.0;
      }
      fVar6 = floorf(fVar6 + *param_2);
      fVar5 = floorf(param_2[9] + DAT_0010b5e4);
      cVar4 = is_solid_tile((int)fVar6,(int)fVar5);
      if (cVar4 != '\x01') {
        param_2[6] = (float)-(int)param_2[6];
      }
      param_2[2] = (float)(int)param_2[6] * fVar1;
      param_2[3] = 0.0;
      move_entity_no_gravity(param_1,param_2);
      if (param_2[2] == 0.0) {
        param_2[6] = (float)-(int)param_2[6];
      }
      param_2[1] = param_2[9];
      return;
    }
    if (fVar6 == 7.00649e-45) {
      if (param_2[10] <= 0.0) {
        fVar6 = (float)rand_range(DAT_0010b614);
        param_2[10] = fVar6;
        fVar6 = (float)rand_range((uint)fVar2 ^ DAT_0010b620);
        param_2[2] = fVar6;
        fVar6 = (float)rand_range(uVar3 ^ DAT_0010b620);
        param_2[3] = fVar6;
        if (((float)(DAT_0010b630 & (uint)param_2[2]) < DAT_0010b640) &&
           ((float)(DAT_0010b630 & (uint)param_2[3]) < DAT_0010b640)) {
          fVar6 = DAT_0010b644;
          if (-1 < (int)param_2[6]) {
            fVar6 = DAT_0010b5e4;
          }
          param_2[2] = fVar6 * fVar2;
        }
      }
      fVar6 = param_2[2];
      fVar5 = param_2[3];
      move_entity_no_gravity(param_1,param_2);
      if (param_2[2] == 0.0) {
        param_2[2] = (float)((uint)fVar6 ^ DAT_0010b620);
      }
      if (param_2[3] == 0.0) {
        param_2[3] = (float)((uint)fVar5 ^ DAT_0010b620);
      }
      param_2[10] = param_2[10] - param_1;
      return;
    }
  }
  param_2[2] = (float)(int)param_2[6] * DAT_0010b600;
  move_entity(param_1,param_2,0);
  if (param_2[2] == 0.0) {
    param_2[6] = (float)-(int)param_2[6];
  }
  return;
}


// Function: draw_world

void draw_world(float *param_1,long param_2,int param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  wchar_t wVar4;
  undefined8 uVar5;
  float fVar6;
  int local_34;
  wchar_t local_30;
  int local_2c;
  int local_28;
  int local_24;
  int local_20;
  int local_1c;
  int local_18;
  int local_14;
  wchar_t local_10;
  int local_c;
  
  if (stdscr == 0) {
    iVar1 = -1;
    iVar2 = -1;
  }
  else {
    iVar1 = *(short *)(stdscr + 4) + 1;
    iVar2 = *(short *)(stdscr + 6) + 1;
  }
  local_c = 0x20;
  local_10 = L'@';
  if (iVar1 + -2 < 0x21) {
    local_c = iVar1 + -3;
  }
  if ((iVar2 + -2) / 2 < 0x40) {
    local_10 = (iVar2 + -2) / 2;
  }
  if (level_width < local_10) {
    local_10 = level_width;
  }
  if (level_width < local_10) {
    local_10 = level_width;
  }
  fVar6 = floorf(*param_1 - (float)local_10 / DAT_0010b648);
  local_14 = (int)fVar6;
  fVar6 = floorf(param_1[1] - (float)local_c / DAT_0010b648);
  local_18 = (int)fVar6;
  if (local_14 < 0) {
    local_14 = 0;
  }
  if (local_18 < 0) {
    local_18 = 0;
  }
  if (level_width - local_10 < local_14) {
    local_14 = level_width - local_10;
  }
  if (local_14 < 0) {
    local_14 = 0;
  }
  if (0x20 - local_c < local_18) {
    local_18 = 0x20 - local_c;
  }
  werase(stdscr);
  if ((0 < local_c) && (L'\0' < local_10)) {
    iVar3 = wmove(stdscr,1,0);
    if (iVar3 != -1) {
      waddch(stdscr,acs_map._432_4_);
    }
    iVar3 = wmove(stdscr,1,local_10 * 2 + 1);
    if (iVar3 != -1) {
      waddch(stdscr,acs_map._428_4_);
    }
    iVar3 = wmove(stdscr,local_c + 2,0);
    if (iVar3 != -1) {
      waddch(stdscr,acs_map._436_4_);
    }
    iVar3 = wmove(stdscr,local_c + 2,local_10 * 2 + 1);
    if (iVar3 != -1) {
      waddch(stdscr,acs_map._424_4_);
    }
    for (local_1c = 0; local_1c < local_10 * 2; local_1c = local_1c + 1) {
      iVar3 = wmove(stdscr,1,local_1c + 1);
      if (iVar3 != -1) {
        waddch(stdscr,acs_map._452_4_);
      }
      iVar3 = wmove(stdscr,local_c + 2,local_1c + 1);
      if (iVar3 != -1) {
        waddch(stdscr,acs_map._452_4_);
      }
    }
    for (local_20 = 0; local_20 < local_c; local_20 = local_20 + 1) {
      iVar3 = wmove(stdscr,local_20 + 2,0);
      if (iVar3 != -1) {
        waddch(stdscr,acs_map._480_4_);
      }
      iVar3 = wmove(stdscr,local_20 + 2,local_10 * 2 + 1);
      if (iVar3 != -1) {
        waddch(stdscr,acs_map._480_4_);
      }
    }
  }
  if ((local_10 * 2 + 2 < iVar2) && (local_c + 2 < iVar1)) {
    wattr_on(stdscr,0x100000,0);
    for (local_24 = 0; local_24 <= local_c; local_24 = local_24 + 1) {
      iVar2 = wmove(stdscr,local_24 + 2,local_10 * 2 + 2);
      if (iVar2 != -1) {
        waddch(stdscr,0x20);
      }
    }
    local_28 = 0;
    while ((local_28 <= local_10 * 2 && (local_c + 3 < iVar1))) {
      iVar2 = wmove(stdscr,local_c + 3,local_28 + 1);
      if (iVar2 != -1) {
        waddch(stdscr,0x20);
      }
      local_28 = local_28 + 1;
    }
    wattr_off(stdscr,0x100000,0);
  }
  for (local_2c = 0; local_2c < local_c; local_2c = local_2c + 1) {
    for (local_30 = L'\0'; local_30 < local_10; local_30 = local_30 + L'\x01') {
      draw_tile_at(local_2c + 2,local_30 * 2 + 1,world[local_2c + local_18][local_30 + local_14]);
    }
  }
  for (local_34 = 0; local_34 < param_3; local_34 = local_34 + 1) {
    fVar6 = floorf(*(float *)(param_2 + (long)local_34 * 0x2c));
    wVar4 = (int)fVar6 - local_14;
    fVar6 = floorf(*(float *)(param_2 + (long)local_34 * 0x2c + 4));
    iVar1 = (int)fVar6 - local_18;
    if ((((L'\xffffffff' < wVar4) && (wVar4 < local_10)) && (-1 < iVar1)) &&
       ((iVar1 < local_c && (iVar1 = wmove(stdscr,iVar1 + 2,wVar4 * 2 + 1), iVar1 != -1)))) {
      uVar5 = entity_glyph(*(undefined4 *)(param_2 + (long)local_34 * 0x2c + 0x20));
      waddnwstr(stdscr,uVar5,0xffffffff);
    }
  }
  fVar6 = floorf(*param_1);
  wVar4 = (int)fVar6 - local_14;
  fVar6 = floorf(param_1[1]);
  local_18 = (int)fVar6 - local_18;
  if (((L'\xffffffff' < wVar4) && (wVar4 < local_10)) &&
     ((-1 < local_18 &&
      ((local_18 < local_c && (iVar1 = wmove(stdscr,local_18 + 2,wVar4 * 2 + 1), iVar1 != -1)))))) {
    uVar5 = player_glyph_for_health(param_1[5]);
    waddnwstr(stdscr,uVar5,0xffffffff);
  }
  return;
}


// Function: find_entity_at

wchar_t find_entity_at(int param_1,int param_2)

{
  float fVar1;
  float fVar2;
  wchar_t local_c;
  
  local_c = L'\0';
  while( true ) {
    if (level_entity_count <= local_c) {
      return L'\xffffffff';
    }
    fVar1 = floorf(level_entities[local_c].x);
    fVar2 = floorf(level_entities[local_c].y);
    if (((int)fVar1 == param_1) && ((int)fVar2 == param_2)) break;
    local_c = local_c + L'\x01';
  }
  return local_c;
}


// Function: draw_hud

void draw_hud(long param_1)

{
  int iVar1;
  undefined4 local_c;
  
  wmove(stdscr,0,0);
  wclrtoeol(stdscr);
  for (local_c = 0; local_c < *(int *)(param_1 + 0x14); local_c = local_c + 1) {
    iVar1 = wmove(stdscr,0,local_c * 2);
    if (iVar1 != -1) {
      waddnwstr(stdscr,heart_glyph,0xffffffff);
    }
  }
  return;
}


// Function: draw_editor

/* WARNING: Removing unreachable block (ram,0x0010675f) */
/* WARNING: Removing unreachable block (ram,0x00107bb1) */

void draw_editor(int param_1,int param_2,char param_3)

{
  long lVar1;
  int iVar2;
  char cVar3;
  int iVar4;
  undefined8 uVar5;
  float fVar6;
  int aiStack_198 [8];
  long alStack_178 [11];
  uint8_t local_119;
  int local_118;
  int local_114;
  int local_110;
  int local_10c;
  byte local_105;
  wchar_t local_104;
  int local_100;
  int local_fc;
  int local_f8;
  undefined4 local_f4;
  undefined4 local_f0;
  undefined4 local_ec;
  int local_e8;
  int local_e4;
  undefined4 local_e0;
  int local_dc;
  int local_d8;
  int local_d4;
  int local_d0;
  undefined4 local_cc;
  int local_c8;
  int local_c4;
  undefined4 local_c0;
  int local_bc;
  int local_b8;
  int local_b4;
  char *local_b0;
  undefined8 local_a8;
  uint8_t local_9d;
  int local_9c;
  int local_98;
  int local_94;
  undefined4 local_90;
  undefined4 local_8c;
  undefined4 local_88;
  undefined4 local_84;
  int local_80;
  int local_7c;
  int local_78;
  uint local_74;
  int local_70;
  int local_6c;
  wchar_t local_68;
  int local_64;
  int local_60;
  wchar_t local_5c;
  int local_58;
  int local_54;
  long local_50;
  long local_48;
  wchar_t local_40;
  int local_3c;
  int local_38;
  int local_34;
  int local_30;
  int local_2c;
  int local_28;
  int local_24;
  int local_20;
  int local_1c;
  
  if (stdscr == 0) {
    local_7c = -1;
    local_80 = -1;
  }
  else {
    local_7c = *(short *)(stdscr + 4) + 1;
    local_80 = *(short *)(stdscr + 6) + 1;
  }
  local_1c = 0x20;
  local_20 = 0x40;
  local_84 = 5;
  local_24 = 0;
  if (developer_mode) {
    local_88 = 6;
    local_8c = 0xe;
    local_90 = 8;
    local_24 = 0xe;
  }
  if ((local_7c + -8) - local_24 < 0x20) {
    local_1c = (local_7c + -8) - local_24;
  }
  if ((local_80 + -2) / 2 < 0x40) {
    local_20 = (local_80 + -2) / 2;
  }
  local_28 = param_1 - local_20 / 2;
  local_2c = param_2 - local_1c / 2;
  if (local_28 < 0) {
    local_28 = 0;
  }
  if (local_2c < 0) {
    local_2c = 0;
  }
  if (level_width - local_20 < local_28) {
    local_28 = level_width - local_20;
  }
  if (local_28 < 0) {
    local_28 = 0;
  }
  if (0x20 - local_1c < local_2c) {
    local_2c = 0x20 - local_1c;
  }
  local_94 = 1;
  local_98 = 2;
  werase(stdscr);
  local_9c = find_entity_at(param_1,param_2);
  local_9d = world[param_2][param_1];
  local_a8 = tile_name(local_9d);
  if (param_3 == '\0') {
    local_b0 = "(saved)";
  }
  else {
    local_b0 = "(unsaved)";
  }
  if (local_9c < 0) {
    mvprintw(0,0,"X:%d Y:%d Tile:%d(%s) ",param_1,param_2,local_9d,local_a8);
    if (stdscr == 0) {
      iVar4 = -1;
    }
    else {
      iVar4 = (int)*(short *)(stdscr + 2);
    }
    iVar4 = wmove(stdscr,0,iVar4);
    if (iVar4 != -1) {
      uVar5 = tile_glyph(local_9d);
      waddnwstr(stdscr,uVar5,0xffffffff);
    }
    if (stdscr == 0) {
      iVar4 = -1;
    }
    else {
      iVar4 = (int)*(short *)(stdscr + 2);
    }
    mvprintw(0,iVar4," W:%d %s",level_width,local_b0);
  }
  else {
    mvprintw(0,0,"X:%d Y:%d Tile:%d(%s) ",param_1,param_2,local_9d,local_a8);
    if (stdscr == 0) {
      iVar4 = -1;
    }
    else {
      iVar4 = (int)*(short *)(stdscr + 2);
    }
    iVar4 = wmove(stdscr,0,iVar4);
    if (iVar4 != -1) {
      uVar5 = tile_glyph(local_9d);
      waddnwstr(stdscr,uVar5,0xffffffff);
    }
    uVar5 = entity_name(level_entities[local_9c].type);
    if (stdscr == 0) {
      iVar4 = -1;
    }
    else {
      iVar4 = (int)*(short *)(stdscr + 2);
    }
    mvprintw(0,iVar4," Ent:%d(%s) ",level_entities[local_9c].type,uVar5);
    if (stdscr == 0) {
      iVar4 = -1;
    }
    else {
      iVar4 = (int)*(short *)(stdscr + 2);
    }
    iVar4 = wmove(stdscr,0,iVar4);
    if (iVar4 != -1) {
      uVar5 = entity_glyph(level_entities[local_9c].type);
      waddnwstr(stdscr,uVar5,0xffffffff);
    }
    if (stdscr == 0) {
      iVar4 = -1;
    }
    else {
      iVar4 = (int)*(short *)(stdscr + 2);
    }
    mvprintw(0,iVar4," W:%d %s",level_width,local_b0);
  }
  wclrtoeol(stdscr);
  if ((0 < local_1c) && (0 < local_20)) {
    iVar4 = wmove(stdscr,local_98 + -1,local_94 + -1);
    if (iVar4 != -1) {
      waddch(stdscr,acs_map._432_4_);
    }
    iVar4 = wmove(stdscr,local_98 + -1,local_20 * 2 + local_94);
    if (iVar4 != -1) {
      waddch(stdscr,acs_map._428_4_);
    }
    iVar4 = wmove(stdscr,local_98 + local_1c,local_94 + -1);
    if (iVar4 != -1) {
      waddch(stdscr,acs_map._436_4_);
    }
    iVar4 = wmove(stdscr,local_98 + local_1c,local_20 * 2 + local_94);
    if (iVar4 != -1) {
      waddch(stdscr,acs_map._424_4_);
    }
    for (local_30 = 0; local_30 < local_20 * 2; local_30 = local_30 + 1) {
      iVar4 = wmove(stdscr,local_98 + -1,local_94 + local_30);
      if (iVar4 != -1) {
        waddch(stdscr,acs_map._452_4_);
      }
      iVar4 = wmove(stdscr,local_98 + local_1c,local_94 + local_30);
      if (iVar4 != -1) {
        waddch(stdscr,acs_map._452_4_);
      }
    }
    for (local_34 = 0; local_34 < local_1c; local_34 = local_34 + 1) {
      iVar4 = wmove(stdscr,local_98 + local_34,local_94 + -1);
      if (iVar4 != -1) {
        waddch(stdscr,acs_map._480_4_);
      }
      iVar4 = wmove(stdscr,local_98 + local_34,local_20 * 2 + local_94);
      if (iVar4 != -1) {
        waddch(stdscr,acs_map._480_4_);
      }
    }
  }
  for (local_38 = 0; local_38 < local_1c; local_38 = local_38 + 1) {
    local_114 = local_38 + local_2c;
    for (local_3c = 0; local_3c < local_20; local_3c = local_3c + 1) {
      local_118 = local_3c + local_28;
      local_119 = world[local_114][local_118];
      draw_tile_at(local_98 + local_38,local_3c * 2 + local_94,local_119);
    }
  }
  for (local_40 = L'\0'; local_40 < level_entity_count; local_40 = local_40 + L'\x01') {
    fVar6 = floorf(level_entities[local_40].x);
    local_10c = (int)fVar6 - local_28;
    fVar6 = floorf(level_entities[local_40].y);
    local_110 = (int)fVar6 - local_2c;
    if ((((-1 < local_10c) && (local_10c < local_20)) && (-1 < local_110)) &&
       ((local_110 < local_1c &&
        (iVar4 = wmove(stdscr,local_98 + local_110,local_10c * 2 + local_94), iVar4 != -1)))) {
      uVar5 = entity_glyph(level_entities[local_40].type);
      waddnwstr(stdscr,uVar5,0xffffffff);
    }
  }
  local_b4 = param_1 - local_28;
  local_b8 = param_2 - local_2c;
  if (((-1 < local_b4) && (local_b4 < local_20)) && ((-1 < local_b8 && (local_b8 < local_1c)))) {
    wattr_on(stdscr,0x200100,0);
    iVar4 = wmove(stdscr,local_98 + local_b8,local_b4 * 2 + local_94);
    if (iVar4 != -1) {
      waddnwstr(stdscr,cursor_glyph,0xffffffff);
    }
    wattr_off(stdscr,0x200100,0);
  }
  local_bc = local_1c + local_98 + 1;
  if (local_1c + local_98 + 3 < local_7c) {
    local_c0 = 2;
    local_c4 = local_80 + -4;
    local_c8 = (local_80 + -8) / 3;
    local_cc = 5;
    if (10 < local_c8) {
      local_d0 = 1;
      local_d4 = local_c8 + 3;
      local_d8 = local_d4 + local_c8 + 2;
      draw_box(1,local_bc,local_c8 + 2,5);
      draw_box(local_d4,local_bc,local_c8 + 2,local_cc);
      draw_box(local_d8,local_bc,local_c8 + 2,local_cc);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200100,0);
      }
      mvprintw(local_bc + 1,local_d0 + 2,"Blocks");
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200100,0);
      }
      wmove(stdscr,local_bc + 2,local_d0 + 2);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x43);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," clear  ",0xffffffff);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x45);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," edit",0xffffffff);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200100,0);
      }
      mvprintw(local_bc + 1,local_d4 + 2,"Entities");
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200100,0);
      }
      wmove(stdscr,local_bc + 2,local_d4 + 2);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x4d);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," modify  ",0xffffffff);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x44);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," delete",0xffffffff);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200100,0);
      }
      mvprintw(local_bc + 1,local_d8 + 2,"Other");
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200100,0);
      }
      wmove(stdscr,local_bc + 2,local_d8 + 2);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x57);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," width",0xffffffff);
      wmove(stdscr,local_bc + 3,local_d8 + 2);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x53);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," save  ",0xffffffff);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200600,0);
      }
      waddch(stdscr,0x51);
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200600,0);
      }
      waddnstr(stdscr," quit",0xffffffff);
    }
  }
  if (developer_mode != false) {
    local_48 = 0;
    local_50 = 0;
    for (local_54 = 0; local_54 < 0xb; local_54 = local_54 + 1) {
      alStack_178[local_54] = 0;
    }
    for (local_58 = 0; local_58 < 0x20; local_58 = local_58 + 1) {
      for (local_5c = L'\0'; local_5c < level_width; local_5c = local_5c + L'\x01') {
        local_105 = world[local_58][local_5c];
        if (local_105 != 0) {
          local_50 = local_50 + 1;
        }
        if (local_105 < 0xb) {
          alStack_178[(int)(uint)local_105] = alStack_178[(int)(uint)local_105] + 1;
        }
        else {
          local_48 = local_48 + 1;
        }
      }
    }
    local_60 = 0;
    for (local_64 = 0; local_64 < 8; local_64 = local_64 + 1) {
      aiStack_198[local_64] = 0;
    }
    for (local_68 = L'\0'; local_68 < level_entity_count; local_68 = local_68 + L'\x01') {
      local_104 = level_entities[local_68].type;
      if ((L'\xffffffff' < local_104) && (local_104 < L'\b')) {
        aiStack_198[local_104] = aiStack_198[local_104] + 1;
      }
      local_60 = local_60 + 1;
    }
    local_dc = local_bc + 5;
    local_e0 = 2;
    local_e4 = local_80 + -4;
    local_e8 = (local_80 + -8) / 3;
    local_ec = 6;
    local_f0 = 0xe;
    local_f4 = 8;
    local_6c = 0xe;
    if ((10 < local_e8) && (local_bc + 0x14 < local_7c)) {
      local_f8 = 1;
      local_fc = local_e8 + 3;
      local_100 = local_fc + local_e8 + 2;
      draw_box(1,local_dc,local_e8 + 2,0x10);
      draw_box(local_fc,local_dc,local_e8 + 2,local_6c + 2);
      draw_box(local_100,local_dc,local_e8 + 2,local_6c + 2);
      local_70 = local_dc + 1;
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200100,0);
      }
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"Dev Info");
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200100,0);
      }
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"world addr=%p",&world);
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"world=%p",world);
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"world size=%zu",world_size);
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"blocks=%zu",local_50);
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"entities=%d",local_60);
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"width=%d",level_width);
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_f8 + 2,"player=(%d,%d)",(int)level_player_x,(int)level_player_y);
      local_70 = local_dc + 1;
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200100,0);
      }
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_fc + 2,"Block Counts");
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200100,0);
      }
      local_74 = 0;
      while ((iVar4 = local_70, (int)local_74 < 0xb && (local_70 <= local_6c + local_dc))) {
        lVar1 = alStack_178[(int)local_74];
        uVar5 = tile_name(local_74 & 0xff);
        iVar4 = local_70;
        local_70 = local_70 + 1;
        mvprintw(iVar4,local_fc + 2,"%d %s: %zu",local_74,uVar5,lVar1);
        local_74 = local_74 + 1;
      }
      if (local_70 <= local_6c + local_dc) {
        local_70 = local_70 + 1;
        mvprintw(iVar4,local_fc + 2,"unknown: %zu",local_48);
      }
      local_70 = local_dc + 1;
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_on(stdscr,0x200000,0);
      }
      else {
        wattr_on(stdscr,0x200100,0);
      }
      iVar4 = local_70;
      local_70 = local_70 + 1;
      mvprintw(iVar4,local_100 + 2,"Entity Counts");
      cVar3 = has_colors();
      if (cVar3 == '\0') {
        wattr_off(stdscr,0x200000,0);
      }
      else {
        wattr_off(stdscr,0x200100,0);
      }
      local_78 = 1;
      while ((local_78 < 8 && (local_70 <= local_6c + local_dc))) {
        iVar4 = aiStack_198[local_78];
        uVar5 = entity_name(local_78);
        iVar2 = local_70;
        local_70 = local_70 + 1;
        mvprintw(iVar2,local_100 + 2,"%d %s: %d",local_78,uVar5,iVar4);
        local_78 = local_78 + 1;
      }
    }
  }
  wrefresh(stdscr);
  return;
}


// Function: run_choice_menu_with_glyphs

int run_choice_menu_with_glyphs
              (long param_1,undefined8 param_2,long param_3,long param_4,int param_5)

{
  int iVar1;
  wint_t local_1c;
  int local_18;
  wint_t local_14;
  int local_10;
  int local_c;
  
  local_c = 0;
  while( true ) {
    while( true ) {
      while( true ) {
        do {
          werase(stdscr);
          mvprintw(2,2,&DAT_0010b3eb,param_2);
          for (local_10 = 0; local_10 < param_5; local_10 = local_10 + 1) {
            if (local_10 == local_c) {
              wattr_on(stdscr,0x40000,0);
            }
            mvprintw(local_10 + 4,4,&DAT_0010b3ee,*(undefined8 *)(param_3 + (long)local_10 * 8));
            if ((param_4 != 0) && (*(long *)(param_4 + (long)local_10 * 8) != 0)) {
              if (stdscr == 0) {
                iVar1 = -1;
              }
              else {
                iVar1 = (int)*(short *)(stdscr + 2);
              }
              iVar1 = wmove(stdscr,local_10 + 4,iVar1);
              if (iVar1 != -1) {
                waddnwstr(stdscr,*(undefined8 *)(param_4 + (long)local_10 * 8),0xffffffff);
              }
            }
            if (local_10 == local_c) {
              wattr_off(stdscr,0x40000,0);
            }
          }
          wrefresh(stdscr);
          local_1c = 0;
          local_18 = wget_wch(stdscr,&local_1c);
        } while (local_18 == -1);
        local_14 = local_1c;
        if (local_18 != 0x100) {
          local_14 = towlower(local_1c);
        }
        if ((local_14 != 0x103) && (local_14 != *(wint_t *)(param_1 + 8))) break;
        local_c = (param_5 + local_c + -1) % param_5;
      }
      if ((local_14 != 0x102) && (local_14 != *(wint_t *)(param_1 + 0xc))) break;
      local_c = (local_c + 1) % param_5;
    }
    if (local_14 == 10) {
      return local_c;
    }
    if (local_14 == 0x157) {
      return local_c;
    }
    if (local_14 == 0xd) break;
    if (local_14 == *(wint_t *)(param_1 + 0x10)) {
      return -1;
    }
  }
  return local_c;
}


// Function: run_editor

void run_editor(wint_t *param_1)

{
  wchar_t wVar1;
  Entity *pEVar2;
  Entity *pEVar3;
  float fVar4;
  float fVar5;
  undefined3 uVar6;
  wchar_t wVar7;
  int iVar8;
  wint_t wVar9;
  undefined8 uVar10;
  long lVar11;
  float fVar12;
  wchar_t awStack_49a8 [8];
  long local_4988 [12];
  long local_4928 [12];
  char local_48c8 [712];
  wint_t local_4600;
  wint_t local_45fc;
  undefined1 local_45f8 [1408];
  undefined1 local_4078 [16384];
  int local_78;
  int local_74;
  wchar_t local_70;
  int local_6c;
  ulong local_68;
  int local_5c;
  int local_58;
  wchar_t local_54;
  wchar_t local_50;
  int local_4c;
  wchar_t local_48;
  wchar_t local_44;
  ulong local_40;
  wchar_t local_34;
  uint local_30;
  wint_t local_2c;
  wchar_t local_28;
  char local_21;
  int local_20;
  wchar_t local_1c;
  
  local_1c = (wchar_t)level_player_x;
  local_20 = (int)level_player_y;
  local_21 = '\0';
  local_28 = level_entity_count;
  memcpy(local_4078,world,world_size);
  if (L'\0' < local_28) {
    memcpy(local_45f8,level_entities,(long)local_28 * 0x2c);
  }
  nodelay(stdscr,0);
  do {
    do {
      while( true ) {
        while( true ) {
          while( true ) {
            while( true ) {
              while( true ) {
                while( true ) {
                  while( true ) {
                    while( true ) {
                      while( true ) {
                        while( true ) {
                          do {
                            if (local_1c < L'\0') {
                              local_1c = L'\0';
                            }
                            if (local_20 < 0) {
                              local_20 = 0;
                            }
                            if (level_width <= local_1c) {
                              local_1c = level_width + L'\xffffffff';
                            }
                            if (0x1f < local_20) {
                              local_20 = 0x1f;
                            }
                            draw_editor(local_1c,local_20,local_21);
                            local_45fc = 0;
                            local_58 = wget_wch(stdscr,&local_45fc);
                          } while (local_58 == -1);
                          local_2c = local_45fc;
                          if (local_58 != 0x100) {
                            local_2c = towlower(local_45fc);
                          }
                          if ((local_2c != 0x104) && (local_2c != *param_1)) break;
                          local_1c = local_1c + L'\xffffffff';
                        }
                        if ((local_2c != 0x105) && (local_2c != param_1[1])) break;
                        local_1c = local_1c + L'\x01';
                      }
                      if ((local_2c != 0x103) && (local_2c != param_1[2])) break;
                      local_20 = local_20 + -1;
                    }
                    if ((local_2c != 0x102) && (local_2c != param_1[3])) break;
                    local_20 = local_20 + 1;
                  }
                  if (local_2c != param_1[5]) break;
                  if (world[local_20][local_1c] != '\0') {
                    world[local_20][local_1c] = '\0';
                    local_21 = '\x01';
                  }
                }
                if (local_2c != param_1[6]) break;
                for (local_30 = 0; (int)local_30 < 0xb; local_30 = local_30 + 1) {
                  uVar10 = tile_name(local_30 & 0xff);
                  snprintf(local_48c8 + (long)(int)local_30 * 0x40,0x40,"%d - %s",(ulong)local_30,
                           uVar10);
                  local_4988[(int)local_30] = (long)(local_48c8 + (long)(int)local_30 * 0x40);
                  local_4928[(int)local_30] = (long)tile_glyphs[(int)local_30];
                }
                local_78 = run_choice_menu_with_glyphs
                                     (param_1,"Select Block",local_4988,local_4928,0xb);
                if (-1 < local_78) {
                  world[local_20][local_1c] = (uint8_t)local_78;
                  local_21 = '\x01';
                }
              }
              if (local_2c != param_1[7]) break;
              local_74 = find_entity_at(local_1c,local_20);
              if (-1 < local_74) {
                iVar8 = level_entity_count + L'\xffffffff';
                fVar12 = level_entities[iVar8].y;
                fVar4 = level_entities[iVar8].vx;
                fVar5 = level_entities[iVar8].vy;
                level_entities[local_74].x = level_entities[iVar8].x;
                level_entities[local_74].y = fVar12;
                level_entities[local_74].vx = fVar4;
                level_entities[local_74].vy = fVar5;
                pEVar2 = level_entities + iVar8;
                uVar6 = *(undefined3 *)&pEVar2->field_0x11;
                wVar7 = pEVar2->health;
                wVar1 = level_entities[iVar8].dir;
                fVar12 = level_entities[iVar8].hurt_timer;
                pEVar3 = level_entities + local_74;
                pEVar3->on_ground = pEVar2->on_ground;
                *(undefined3 *)&pEVar3->field_0x11 = uVar6;
                pEVar3->health = wVar7;
                level_entities[local_74].dir = wVar1;
                level_entities[local_74].hurt_timer = fVar12;
                fVar12 = level_entities[iVar8].anchor_y;
                fVar4 = level_entities[iVar8].ai_timer;
                wVar7 = level_entities[iVar8].type;
                level_entities[local_74].hurt_timer = level_entities[iVar8].hurt_timer;
                level_entities[local_74].type = wVar7;
                level_entities[local_74].anchor_y = fVar12;
                level_entities[local_74].ai_timer = fVar4;
                level_entity_count = level_entity_count + L'\xffffffff';
                local_21 = '\x01';
              }
            }
            if (local_2c != param_1[8]) break;
            local_34 = find_entity_at(local_1c,local_20);
            local_68 = 7;
            for (local_40 = 0; local_40 < local_68; local_40 = local_40 + 1) {
              local_70 = entity_infos[local_40].id;
              snprintf(local_48c8 + local_40 * 0x40,0x40,"%d - %s",(ulong)(uint)local_70,
                       entity_infos[local_40].name);
              local_4928[local_40] = (long)(local_48c8 + local_40 * 0x40);
              local_4988[local_40] = (long)entity_infos[local_40].glyph;
              awStack_49a8[local_40] = local_70;
            }
            local_6c = run_choice_menu_with_glyphs
                                 (param_1,"Select Entity",local_4928,local_4988,
                                  local_68 & 0xffffffff);
            wVar7 = level_entity_count;
            if (-1 < local_6c) {
              if ((local_34 < L'\0') && (level_entity_count < L' ')) {
                local_34 = level_entity_count;
                wVar1 = awStack_49a8[local_6c];
                lVar11 = (long)level_entity_count;
                level_entity_count = level_entity_count + L'\x01';
                level_entities[lVar11].x = (float)local_1c;
                level_entities[wVar7].y = (float)local_20;
                level_entities[wVar7].vx = 0.0;
                level_entities[wVar7].vy = 0.0;
                level_entities[wVar7].on_ground = false;
                level_entities[wVar7].health = L'\0';
                level_entities[wVar7].dir = L'\x01';
                level_entities[wVar7].hurt_timer = 0.0;
                level_entities[wVar7].type = wVar1;
                level_entities[wVar7].anchor_y = (float)local_20;
                level_entities[wVar7].ai_timer = 0.0;
              }
              if (L'\xffffffff' < local_34) {
                level_entities[local_34].type = awStack_49a8[local_6c];
                level_entities[local_34].x = (float)local_1c;
                level_entities[local_34].y = (float)local_20;
                level_entities[local_34].anchor_y = level_entities[local_34].y;
                level_entities[local_34].ai_timer = 0.0;
                local_21 = '\x01';
              }
            }
          }
          if (local_2c != param_1[9]) break;
          memcpy(local_4078,world,world_size);
          local_28 = level_entity_count;
          if (L'\0' < level_entity_count) {
            memcpy(local_45f8,level_entities,(long)level_entity_count * 0x2c);
          }
          local_21 = '\0';
        }
        if (local_2c != param_1[10]) break;
        local_44 = level_width;
        wmove(stdscr,0,0);
        wclrtoeol(stdscr);
        mvprintw(0,0,"New width (%d-%d): ",0x40,0x200);
        echo();
        curs_set(1);
        iVar8 = wgetnstr(stdscr,local_48c8,0x1f);
        if (iVar8 != -1) {
          local_48 = atoi(local_48c8);
          if (local_48 < L'@') {
            local_48 = L'@';
          }
          else if (L'Ȁ' < local_48) {
            local_48 = L'Ȁ';
          }
          local_44 = local_48;
        }
        noecho();
        curs_set(0);
        if (local_44 != level_width) {
          if (local_44 < level_width) {
            for (local_4c = 0; local_4c < 0x20; local_4c = local_4c + 1) {
              for (local_50 = local_44; local_50 < level_width; local_50 = local_50 + L'\x01') {
                world[local_4c][local_50] = '\0';
              }
            }
            local_54 = L'\0';
            while (local_54 < level_entity_count) {
              fVar12 = floorf(level_entities[local_54].x);
              if ((int)fVar12 < local_44) {
                local_54 = local_54 + L'\x01';
              }
              else {
                iVar8 = level_entity_count + L'\xffffffff';
                lVar11 = (long)local_54;
                fVar12 = level_entities[iVar8].y;
                fVar4 = level_entities[iVar8].vx;
                fVar5 = level_entities[iVar8].vy;
                level_entities[lVar11].x = level_entities[iVar8].x;
                level_entities[lVar11].y = fVar12;
                level_entities[lVar11].vx = fVar4;
                level_entities[lVar11].vy = fVar5;
                pEVar2 = level_entities + iVar8;
                uVar6 = *(undefined3 *)&pEVar2->field_0x11;
                wVar7 = pEVar2->health;
                wVar1 = level_entities[iVar8].dir;
                fVar12 = level_entities[iVar8].hurt_timer;
                pEVar3 = level_entities + lVar11;
                pEVar3->on_ground = pEVar2->on_ground;
                *(undefined3 *)&pEVar3->field_0x11 = uVar6;
                pEVar3->health = wVar7;
                level_entities[lVar11].dir = wVar1;
                level_entities[lVar11].hurt_timer = fVar12;
                fVar12 = level_entities[iVar8].anchor_y;
                fVar4 = level_entities[iVar8].ai_timer;
                wVar7 = level_entities[iVar8].type;
                level_entities[lVar11].hurt_timer = level_entities[iVar8].hurt_timer;
                level_entities[lVar11].type = wVar7;
                level_entities[lVar11].anchor_y = fVar12;
                level_entities[lVar11].ai_timer = fVar4;
                level_entity_count = level_entity_count + L'\xffffffff';
              }
            }
            fVar12 = floorf(level_player_x);
            if (local_44 <= (int)fVar12) {
              level_player_x = (float)(local_44 + L'\xffffffff');
            }
            if (local_44 <= local_1c) {
              local_1c = local_44 + L'\xffffffff';
            }
          }
          level_width = local_44;
          local_21 = '\x01';
        }
      }
    } while (local_2c != param_1[4]);
    if (local_21 == '\0') goto LAB_00109035;
    mvprintw(0,0,"Unsaved changes. Exit without saving? (y/n)");
    wclrtoeol(stdscr);
    wrefresh(stdscr);
    local_4600 = 0;
    local_5c = wget_wch(stdscr,&local_4600);
  } while ((local_5c == -1) || (wVar9 = towlower(local_4600), wVar9 != 0x79));
  memcpy(world,local_4078,world_size);
  level_entity_count = local_28;
  if (L'\0' < local_28) {
    memcpy(level_entities,local_45f8,(long)local_28 * 0x2c);
  }
LAB_00109035:
  nodelay(stdscr,1);
  return;
}


// Function: run_menu

int run_menu(wint_t *param_1)

{
  char cVar1;
  size_t sVar2;
  wint_t local_ac;
  char *local_a8 [4];
  undefined *local_88;
  int local_74;
  int local_70;
  int local_6c;
  int local_68;
  int local_64;
  int local_60;
  int local_5c;
  int local_58;
  int local_54;
  int local_50;
  int local_4c;
  char *local_48;
  char *local_40;
  char *local_38;
  int local_30;
  int local_2c;
  int local_28;
  wint_t local_24;
  int local_20;
  int local_1c;
  int local_18;
  int local_14;
  int local_10;
  int local_c;
  
  local_a8[0] = "Play";
  local_a8[1] = "Build";
  local_a8[2] = "Export";
  local_a8[3] = "Import";
  local_88 = &DAT_0010b475;
  local_28 = 5;
  local_c = 0;
  local_10 = 0;
  while( true ) {
    while( true ) {
      while( true ) {
        while( true ) {
          while( true ) {
            while( true ) {
              if (stdscr == 0) {
                local_2c = -1;
                local_30 = -1;
              }
              else {
                local_2c = *(short *)(stdscr + 4) + 1;
                local_30 = *(short *)(stdscr + 6) + 1;
              }
              werase(stdscr);
              wborder(stdscr,0,0,0,0,0,0,0,0);
              local_38 = "Blockman Builder";
              local_40 = "Arrows/Enter to select";
              local_48 = "Q to quit menu";
              sVar2 = strlen("Blockman Builder");
              local_4c = (int)sVar2;
              sVar2 = strlen(local_40);
              local_50 = (int)sVar2;
              sVar2 = strlen(local_48);
              local_54 = (int)sVar2;
              local_14 = 0;
              for (local_18 = 0; local_18 < local_28; local_18 = local_18 + 1) {
                sVar2 = strlen(local_a8[local_18]);
                local_74 = (int)sVar2;
                if (local_14 < local_74) {
                  local_14 = local_74;
                }
              }
              local_58 = local_14;
              local_5c = (local_30 - local_14) / 2;
              local_60 = (local_30 - local_4c) / 2;
              local_64 = (local_30 - local_50) / 2;
              local_68 = (local_30 - local_54) / 2;
              local_1c = (local_2c - local_28) / 2 + -3;
              if (local_1c < 2) {
                local_1c = 2;
              }
              if (developer_mode != false) {
                cVar1 = has_colors();
                if (cVar1 == '\0') {
                  wattr_on(stdscr,0x240000,0);
                }
                else {
                  wattr_on(stdscr,0x240500,0);
                }
                mvprintw(local_1c + -2,(local_30 + -0xf) / 2,"DEVELOPER MODE");
                cVar1 = has_colors();
                if (cVar1 == '\0') {
                  wattr_off(stdscr,0x240000,0);
                }
                else {
                  wattr_off(stdscr,0x240500,0);
                }
              }
              cVar1 = has_colors();
              if (cVar1 != '\0') {
                wattr_on(stdscr,0x200200,0);
              }
              mvprintw(local_1c,local_60,&DAT_0010b3eb,local_38);
              cVar1 = has_colors();
              if (cVar1 != '\0') {
                wattr_off(stdscr,0x200200,0);
              }
              mvprintw(local_1c + 1,local_60,&DAT_0010b4d9,local_4c,"------------------------");
              mvprintw(local_1c + 2,local_64,&DAT_0010b3eb,local_40);
              mvprintw(local_1c + 3,local_68,&DAT_0010b3eb,local_48);
              for (local_20 = 0; local_20 < local_28; local_20 = local_20 + 1) {
                local_70 = local_20 + local_1c + 5;
                if (local_20 == local_c) {
                  cVar1 = has_colors();
                  if (cVar1 == '\0') {
                    wattr_on(stdscr,0x40000,0);
                  }
                  else {
                    wattr_on(stdscr,0x200300,0);
                  }
                }
                mvprintw(local_70,local_5c,&DAT_0010b3eb,local_a8[local_20]);
                if (local_20 == local_c) {
                  cVar1 = has_colors();
                  if (cVar1 == '\0') {
                    wattr_off(stdscr,0x40000,0);
                  }
                  else {
                    wattr_off(stdscr,0x200300,0);
                  }
                }
              }
              wrefresh(stdscr);
              local_ac = 0;
              local_6c = wget_wch(stdscr,&local_ac);
              if (local_6c != -1) break;
              usleep(10000);
            }
            local_24 = local_ac;
            if (local_6c != 0x100) {
              local_24 = towlower(local_ac);
            }
            if ((local_24 != 0x103) && (local_24 != param_1[2])) break;
            if ((local_10 == 0) || (local_10 == 1)) {
              local_10 = local_10 + 1;
            }
            else {
              local_10 = 0;
            }
            local_c = (local_28 + local_c + -1) % local_28;
          }
          if ((local_24 != 0x102) && (local_24 != param_1[3])) break;
          if ((local_10 == 2) || (local_10 == 3)) {
            local_10 = local_10 + 1;
          }
          else {
            local_10 = 0;
          }
          local_c = (local_c + 1) % local_28;
        }
        if ((local_24 != 0x104) && (local_24 != *param_1)) break;
        if ((local_10 == 4) || (local_10 == 6)) {
          local_10 = local_10 + 1;
        }
        else {
          local_10 = 0;
        }
      }
      if ((local_24 != 0x105) && (local_24 != param_1[1])) break;
      if ((local_10 == 5) || (local_10 == 7)) {
        local_10 = local_10 + 1;
      }
      else {
        local_10 = 0;
      }
    }
    if (local_24 == param_1[4]) break;
    if (((local_24 == 10) || (local_24 == 0x157)) || (local_24 == 0xd)) {
      if (local_10 != 8) {
        return local_c;
      }
      developer_mode = true;
      local_10 = 0;
    }
    else {
      local_10 = 0;
    }
  }
  return 4;
}


// Function: show_interstitial

void show_interstitial(char *param_1,undefined4 param_2)

{
  int iVar1;
  int iVar2;
  int iVar3;
  size_t sVar4;
  
  if (stdscr == 0) {
    iVar1 = -1;
    iVar2 = -1;
  }
  else {
    iVar1 = *(short *)(stdscr + 4) + 1;
    iVar2 = *(short *)(stdscr + 6) + 1;
  }
  sVar4 = strlen(param_1);
  iVar3 = (int)sVar4 + 6;
  iVar1 = (iVar1 + -5) / 2;
  iVar2 = (iVar2 - iVar3) / 2;
  werase(stdscr);
  draw_box(iVar2,iVar1,iVar3,5);
  mvprintw(iVar1 + 2,iVar2 + 3,&DAT_0010b3eb,param_1);
  wrefresh(stdscr);
  napms(param_2);
  return;
}


// Function: run_game

int run_game(wint_t *param_1)

{
  undefined8 uVar1;
  char cVar2;
  long lVar3;
  long lVar4;
  float fVar5;
  wint_t local_4630;
  wchar_t local_462c;
  undefined8 local_4628;
  undefined8 auStack_4620 [2];
  undefined8 uStack_460c;
  undefined8 auStack_4604 [171];
  float local_40a8;
  float local_40a4;
  float local_40a0;
  float local_409c;
  char local_4098;
  int local_4094;
  undefined4 local_4090;
  float local_408c;
  undefined4 local_4088;
  undefined4 local_4084;
  undefined4 local_4080;
  undefined1 local_4078 [16384];
  long local_78;
  float local_6c;
  int local_68;
  int local_64;
  float local_60;
  float local_5c;
  float local_58;
  float local_54;
  float local_50;
  float local_4c;
  float local_48;
  float local_44;
  wchar_t local_40;
  wchar_t local_3c;
  wchar_t local_38;
  wchar_t local_34;
  wint_t local_30;
  int local_2c;
  char local_25;
  float local_24;
  int local_20;
  char local_19;
  
  memcpy(local_4078,world,world_size);
  spawn_mushroom_request = false;
  local_40a8 = level_player_x;
  local_40a4 = level_player_y;
  local_40a0 = 0.0;
  local_409c = 0.0;
  local_4098 = '\0';
  local_4094 = 2;
  local_4090 = 1;
  local_408c = 0.0;
  local_4088 = 0;
  local_4084 = 0;
  local_4080 = 0;
  local_462c = level_entity_count;
  if (L'\0' < level_entity_count) {
    memcpy(&local_4628,level_entities,(long)level_entity_count * 0x2c);
  }
  local_19 = '\x01';
  local_20 = 0;
  local_44 = DAT_0010b64c;
  local_48 = DAT_0010b5fc;
  local_4c = DAT_0010b650;
  local_50 = DAT_0010b654;
  local_54 = DAT_0010b658;
  do {
    if (local_19 == '\0') {
      memcpy(world,local_4078,world_size);
      if (local_20 == 1) {
        show_interstitial("YOU WIN!",3000);
      }
      else if (local_20 == 2) {
        show_interstitial("GAME OVER",3000);
      }
      return local_20;
    }
    local_24 = 0.0;
    local_25 = '\0';
    local_58 = local_40a4;
    local_4630 = 0;
    local_2c = wget_wch(stdscr,&local_4630);
    while (local_2c != -1) {
      local_30 = local_4630;
      if (local_2c != 0x100) {
        local_30 = towlower(local_4630);
      }
      if (local_30 == param_1[4]) {
        local_19 = '\0';
        local_20 = 0;
      }
      else if (local_30 == *param_1) {
        local_24 = DAT_0010b644;
      }
      else if (local_30 == param_1[1]) {
        local_24 = DAT_0010b5e4;
      }
      else if ((local_30 == param_1[2]) || (local_30 == 0x20)) {
        local_25 = '\x01';
      }
      local_2c = wget_wch(stdscr,&local_4630);
    }
    local_60 = local_48;
    local_5c = local_44;
    if (local_4098 == '\0') {
      local_5c = DAT_0010b640 * local_44;
      local_60 = DAT_0010b640 * local_48;
    }
    if (local_24 == 0.0) {
      if (local_40a0 <= 0.0) {
        if (local_40a0 < 0.0) {
          local_40a0 = fminf(local_40a0 + local_60 * local_54,0.0);
        }
      }
      else {
        local_40a0 = fmaxf(local_40a0 - local_60 * local_54,0.0);
      }
    }
    else {
      local_40a0 = local_24 * local_5c * local_54 + local_40a0;
    }
    if (local_40a0 <= local_4c) {
      if (local_40a0 < (float)((uint)local_4c ^ DAT_0010b620)) {
        local_40a0 = (float)((uint)local_4c ^ DAT_0010b620);
      }
    }
    else {
      local_40a0 = local_4c;
    }
    if ((local_25 != '\0') && (local_4098 != '\0')) {
      local_409c = local_50;
      local_4098 = '\0';
    }
    move_entity(local_54,&local_40a8,1);
    if (0.0 < local_408c) {
      local_408c = fmaxf(local_408c - local_54,0.0);
    }
    fVar5 = floorf(local_40a8);
    local_64 = (int)fVar5;
    fVar5 = floorf(local_40a4);
    local_68 = (int)fVar5;
    cVar2 = is_goal_tile(local_64,local_68);
    if ((cVar2 != '\0') || (cVar2 = is_goal_tile(local_64,local_68 + 1), cVar2 != '\0')) {
      local_19 = '\0';
      local_20 = 1;
    }
    if ((developer_mode != true) && (fVar5 = floorf(local_40a4 + DAT_0010b5f4), 0x1e < (int)fVar5))
    {
      local_4094 = -1;
    }
    if (spawn_mushroom_request != false) {
      spawn_mushroom(&local_4628,&local_462c,&local_40a8,spawn_mushroom_x,spawn_mushroom_y);
      spawn_mushroom_request = false;
    }
    local_34 = L'\0';
    while (local_34 < local_462c) {
      local_78 = (long)&local_4628 + (long)local_34 * 0x2c;
      update_entity(local_54,local_78,&local_40a8);
      if (*(int *)(local_78 + 0x14) < 0) {
        lVar3 = (long)local_34 * 0x2c;
        lVar4 = (long)(local_462c + L'\xffffffff') * 0x2c;
        uVar1 = *(undefined8 *)((long)auStack_4620 + lVar4);
        *(undefined8 *)((long)&local_4628 + lVar3) = *(undefined8 *)((long)&local_4628 + lVar4);
        *(undefined8 *)((long)auStack_4620 + lVar3) = uVar1;
        uVar1 = *(undefined8 *)(&stack0xffffffffffffb9f0 + lVar4);
        *(undefined8 *)((long)auStack_4620 + lVar3 + 8) =
             *(undefined8 *)((long)auStack_4620 + lVar4 + 8);
        *(undefined8 *)(&stack0xffffffffffffb9f0 + lVar3) = uVar1;
        uVar1 = *(undefined8 *)((long)auStack_4604 + lVar4);
        *(undefined8 *)((long)&uStack_460c + lVar3) = *(undefined8 *)((long)&uStack_460c + lVar4);
        *(undefined8 *)((long)auStack_4604 + lVar3) = uVar1;
        local_462c = local_462c + L'\xffffffff';
      }
      else {
        local_34 = local_34 + L'\x01';
      }
    }
    local_38 = L'\0';
    while (local_38 < local_462c) {
      if ((*(int *)((long)auStack_4604 + (long)local_38 * 0x2c + -4) == 7) &&
         (cVar2 = entities_overlap(&local_40a8,(long)&local_4628 + (long)local_38 * 0x2c),
         cVar2 != '\0')) {
        if (local_4094 < 3) {
          local_4094 = local_4094 + 1;
        }
        lVar3 = (long)local_38 * 0x2c;
        lVar4 = (long)(local_462c + L'\xffffffff') * 0x2c;
        uVar1 = *(undefined8 *)((long)auStack_4620 + lVar4);
        *(undefined8 *)((long)&local_4628 + lVar3) = *(undefined8 *)((long)&local_4628 + lVar4);
        *(undefined8 *)((long)auStack_4620 + lVar3) = uVar1;
        uVar1 = *(undefined8 *)(&stack0xffffffffffffb9f0 + lVar4);
        *(undefined8 *)((long)auStack_4620 + lVar3 + 8) =
             *(undefined8 *)((long)auStack_4620 + lVar4 + 8);
        *(undefined8 *)(&stack0xffffffffffffb9f0 + lVar3) = uVar1;
        uVar1 = *(undefined8 *)((long)auStack_4604 + lVar4);
        *(undefined8 *)((long)&uStack_460c + lVar3) = *(undefined8 *)((long)&uStack_460c + lVar4);
        *(undefined8 *)((long)auStack_4604 + lVar3) = uVar1;
        local_462c = local_462c + L'\xffffffff';
      }
      else {
        local_38 = local_38 + L'\x01';
      }
    }
    local_3c = L'\0';
    while (local_3c < local_462c) {
      if ((((*(int *)((long)auStack_4604 + (long)local_3c * 0x2c + -4) == 7) ||
           (cVar2 = entities_overlap(&local_40a8,(long)&local_4628 + (long)local_3c * 0x2c),
           cVar2 == '\0')) ||
          (local_6c = DAT_0010b5f4 + local_58,
          DAT_0010b658 + *(float *)((long)auStack_4620 + (long)local_3c * 0x2c + -4) < local_6c)) ||
         (local_409c < 0.0)) {
        local_3c = local_3c + L'\x01';
      }
      else {
        lVar3 = (long)local_3c * 0x2c;
        lVar4 = (long)(local_462c + L'\xffffffff') * 0x2c;
        uVar1 = *(undefined8 *)((long)auStack_4620 + lVar4);
        *(undefined8 *)((long)&local_4628 + lVar3) = *(undefined8 *)((long)&local_4628 + lVar4);
        *(undefined8 *)((long)auStack_4620 + lVar3) = uVar1;
        uVar1 = *(undefined8 *)(&stack0xffffffffffffb9f0 + lVar4);
        *(undefined8 *)((long)auStack_4620 + lVar3 + 8) =
             *(undefined8 *)((long)auStack_4620 + lVar4 + 8);
        *(undefined8 *)(&stack0xffffffffffffb9f0 + lVar3) = uVar1;
        uVar1 = *(undefined8 *)((long)auStack_4604 + lVar4);
        *(undefined8 *)((long)&uStack_460c + lVar3) = *(undefined8 *)((long)&uStack_460c + lVar4);
        *(undefined8 *)((long)auStack_4604 + lVar3) = uVar1;
        local_462c = local_462c + L'\xffffffff';
      }
    }
    if ((developer_mode != true) && (local_408c <= 0.0)) {
      for (local_40 = L'\0'; local_40 < local_462c; local_40 = local_40 + L'\x01') {
        if (((*(int *)((long)auStack_4604 + (long)local_40 * 0x2c + -4) != 7) &&
            (cVar2 = entities_overlap(&local_40a8,(long)&local_4628 + (long)local_40 * 0x2c),
            cVar2 != '\0')) &&
           (*(float *)((long)auStack_4620 + (long)local_40 * 0x2c + -4) <= DAT_0010b65c + local_40a4
           )) {
          local_4094 = local_4094 + -1;
          local_408c = DAT_0010b640;
          break;
        }
      }
    }
    draw_world(&local_40a8,&local_4628,local_462c);
    draw_hud(&local_40a8);
    wrefresh(stdscr);
    if (local_4094 < 0) {
      local_19 = '\0';
      local_20 = 2;
    }
    usleep((__useconds_t)(long)(DAT_0010b660 * local_54));
  } while( true );
}


// Function: main

undefined8 main(int param_1,undefined8 *param_2)

{
  char cVar1;
  int iVar2;
  time_t tVar3;
  int *piVar4;
  char *pcVar5;
  undefined8 uVar6;
  undefined1 local_4068 [48];
  uint8_t local_4038 [16396];
  undefined4 local_2c;
  char local_25;
  int local_24;
  char *local_20;
  int local_14;
  char *local_10;
  
  world = (uint8_t (*) [512])local_4038;
  world_size = 0x4000;
  setlocale(6,"");
  tVar3 = time((time_t *)0x0);
  srand((uint)tVar3);
  initscr();
  cbreak();
  noecho();
  keypad(stdscr,1);
  nodelay(stdscr,1);
  curs_set(0);
  cVar1 = has_colors();
  if (cVar1 != '\0') {
    start_color();
    use_default_colors();
    init_pair(1,1,0xffffffff);
    init_pair(2,6,0xffffffff);
    init_pair(3,3,0xffffffff);
    init_pair(4,7,0xffffffff);
    init_pair(5,2,0xffffffff);
    init_pair(6,5,0xffffffff);
  }
  local_10 = "level.txt";
  for (local_14 = 1; local_14 < param_1; local_14 = local_14 + 1) {
    iVar2 = strcmp((char *)param_2[local_14],"--level");
    if ((iVar2 == 0) && (local_14 + 1 < param_1)) {
      local_10 = (char *)param_2[(long)local_14 + 1];
      local_14 = local_14 + 1;
    }
  }
  cVar1 = load_level_from_base64_file(local_10);
  if (cVar1 != '\x01') {
    clear_world();
    level_entity_count = L'\0';
  }
  set_default_keys(local_4068);
  local_20 = "keys-us.txt";
  local_24 = 1;
  do {
    if (param_1 <= local_24) {
      cVar1 = load_key_bindings(local_20,local_4068);
      if ((cVar1 == '\x01') || (iVar2 = strcmp(local_20,"keys-us.txt"), iVar2 == 0)) {
        local_25 = '\x01';
        while (local_25 != '\0') {
          local_2c = run_menu(local_4068);
          switch(local_2c) {
          case 0:
            run_game(local_4068);
            break;
          case 1:
            run_editor(local_4068);
            break;
          case 2:
            show_level_export();
            break;
          case 3:
            show_level_import();
            break;
          case 4:
            local_25 = '\0';
          }
        }
        endwin();
        uVar6 = 0;
      }
      else {
        endwin();
        piVar4 = __errno_location();
        pcVar5 = strerror(*piVar4);
        fprintf(stderr,"Failed to load keys file: %s (%s)\n",local_20,pcVar5);
        uVar6 = 1;
      }
      return uVar6;
    }
    iVar2 = strcmp((char *)param_2[local_24],"--keys");
    if ((iVar2 == 0) && (local_24 + 1 < param_1)) {
      local_20 = (char *)param_2[(long)local_24 + 1];
      local_24 = local_24 + 1;
    }
    else {
      iVar2 = strcmp((char *)param_2[local_24],"--help");
      if ((iVar2 == 0) || (iVar2 = strcmp((char *)param_2[local_24],"-h"), iVar2 == 0)) {
        endwin();
        printf("Usage: %s [--keys <file>] [--level <file>]\n",*param_2);
        return 0;
      }
    }
    local_24 = local_24 + 1;
  } while( true );
}


// Function: _fini

void _fini(void)

{
  return;
}

