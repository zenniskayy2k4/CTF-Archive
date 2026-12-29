
// Function: _init

int _init(EVP_PKEY_CTX *ctx)

{
  int iVar1;
  
  iVar1 = 0;
  if (PTR___gmon_start___00103fe8 != (undefined *)0x0) {
    iVar1 = (*(code *)PTR___gmon_start___00103fe8)();
  }
  return iVar1;
}


// Function: FUN_00101020

void FUN_00101020(void)

{
  (*(code *)PTR_00103f78)();
  return;
}


// Function: main

undefined8 main(void)

{
  int iVar1;
  char *pcVar2;
  size_t sVar3;
  long in_FS_OFFSET;
  undefined4 local_e8;
  undefined4 local_e4;
  undefined4 local_e0;
  undefined4 local_dc;
  int local_d8;
  char local_d4;
  undefined2 uStack_d3;
  char local_b8 [136];
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  puts("(type HELP for commands)");
  do {
    pcVar2 = fgets(local_b8,0x80,stdin);
    if (pcVar2 == (char *)0x0) {
LAB_00101339:
      if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
        __stack_chk_fail();
      }
      return 0;
    }
    sVar3 = strcspn(local_b8,"\n");
    local_b8[sVar3] = '\0';
    __isoc99_sscanf(local_b8,&DAT_0010206c,&local_d8);
    if ((local_d8 == 0x41455243) && (CONCAT22(uStack_d3,CONCAT11(local_d4,0x41)) == 0x455441)) {
      iVar1 = __isoc99_sscanf(local_b8,"CREATE %d %d %d",&local_e4,&local_e0,&local_dc);
      if (iVar1 == 3) {
        cmd_create(local_e4,local_e0,local_dc);
      }
    }
    else if (local_d8 == 0x544553) {
      iVar1 = __isoc99_sscanf(local_b8,"SET %d %d %d 0x%x",&local_e8,&local_e4,&local_e0,&local_dc);
      if (iVar1 == 4) {
        cmd_set(local_e8,local_e4,local_e0,local_dc);
      }
    }
    else if (local_d8 == 0x544547) {
      iVar1 = __isoc99_sscanf(local_b8,"GET %d",&local_dc);
      if (iVar1 == 1) {
        cmd_get(local_dc);
      }
    }
    else if ((local_d8 == 0x454c4544) && (CONCAT22(uStack_d3,CONCAT11(local_d4,0x45)) == 0x455445))
    {
      iVar1 = __isoc99_sscanf(local_b8,"DELETE %d",&local_dc);
      if (iVar1 == 1) {
        cmd_delete(local_dc);
      }
    }
    else if ((local_d8 == 0x41544547) && (CONCAT22(uStack_d3,CONCAT11(local_d4,0x41)) == 0x4c4c41))
    {
      cmd_getall();
    }
    else if ((local_d8 == 0x504c4548) && (local_d4 == '\0')) {
      cmd_help();
    }
    else if ((local_d8 == 0x54495845) && (local_d4 == '\0')) {
      puts("BYE");
      goto LAB_00101339;
    }
    fflush(stdout);
  } while( true );
}


// Function: _start

void processEntry _start(undefined8 param_1,undefined8 param_2)

{
  undefined1 auStack_8 [8];
  
  (*(code *)PTR___libc_start_main_00103fd8)(main,param_2,&stack0x00000008,0,0,param_1,auStack_8);
  do {
                    /* WARNING: Do nothing block with infinite loop */
  } while( true );
}


// Function: deregister_tm_clones

/* WARNING: Removing unreachable block (ram,0x001013c3) */
/* WARNING: Removing unreachable block (ram,0x001013cf) */

void deregister_tm_clones(void)

{
  return;
}


// Function: register_tm_clones

/* WARNING: Removing unreachable block (ram,0x00101404) */
/* WARNING: Removing unreachable block (ram,0x00101410) */

void register_tm_clones(void)

{
  return;
}


// Function: __do_global_dtors_aux

void __do_global_dtors_aux(void)

{
  if (completed_0 == '\0') {
    if (PTR___cxa_finalize_00103ff8 != (undefined *)0x0) {
      __cxa_finalize(__dso_handle);
    }
    deregister_tm_clones();
    completed_0 = 1;
    return;
  }
  return;
}


// Function: find_canvas

int * find_canvas(int param_1)

{
  int *piVar1;
  undefined8 *puVar2;
  
  if (0 < canvas_count) {
    puVar2 = &canvases;
    do {
      piVar1 = (int *)*puVar2;
      if ((piVar1 != (int *)0x0) && (*piVar1 == param_1)) {
        return piVar1;
      }
      puVar2 = puVar2 + 1;
    } while (puVar2 != &canvases + canvas_count);
  }
  return (int *)0x0;
}


// Function: cmd_create

void cmd_create(uint param_1,uint param_2,uint param_3)

{
  int iVar1;
  uint *puVar2;
  void *pvVar3;
  long lVar4;
  
  iVar1 = canvas_count;
  if (0x31 < param_2 - 1) {
    puts("ERROR");
    return;
  }
  if ((param_3 - 1 < 0x32) && (lVar4 = (long)canvas_count, canvas_count < 10)) {
    puVar2 = malloc(0x18);
    puVar2[1] = param_2;
    *puVar2 = param_1;
    puVar2[2] = param_3;
    pvVar3 = calloc((long)(int)(param_2 * param_3 * 3),1);
    *(void **)(puVar2 + 4) = pvVar3;
    canvas_count = iVar1 + 1;
    (&canvases)[lVar4] = puVar2;
    printf("OK %d\n",(ulong)param_1);
    return;
  }
  puts("ERROR");
  return;
}


// Function: cmd_set

void cmd_set(int param_1,int param_2,int param_3,undefined4 param_4)

{
  int *piVar1;
  undefined8 *puVar2;
  long lVar3;
  
  if (0 < canvas_count) {
    puVar2 = &canvases;
    do {
      piVar1 = (int *)*puVar2;
      if ((piVar1 != (int *)0x0) && (param_1 == *piVar1)) {
        param_2 = param_3 * piVar1[1] + param_2;
        if (param_2 < piVar1[1] * piVar1[2]) {
          lVar3 = (long)(param_2 * 3);
          *(char *)(*(long *)(piVar1 + 4) + lVar3) = (char)((uint)param_4 >> 0x10);
          *(char *)(*(long *)(piVar1 + 4) + 1 + lVar3) = (char)((uint)param_4 >> 8);
          *(char *)(*(long *)(piVar1 + 4) + 2 + lVar3) = (char)param_4;
          puts("OK");
          return;
        }
        break;
      }
      puVar2 = puVar2 + 1;
    } while (puVar2 != &canvases + canvas_count);
  }
  puts("ERROR");
  return;
}


// Function: cmd_getall

void cmd_getall(void)

{
  uint *puVar1;
  long lVar2;
  
  printf("CANVASES %d\n",(ulong)canvas_count);
  if (0 < (int)canvas_count) {
    lVar2 = 0;
    do {
      puVar1 = (uint *)(&canvases)[lVar2];
      if (puVar1 != (uint *)0x0) {
        printf("%d %dx%d\n",(ulong)*puVar1,(ulong)puVar1[1],(ulong)puVar1[2],
               *(undefined8 *)(puVar1 + 4));
      }
      lVar2 = lVar2 + 1;
    } while ((int)lVar2 < (int)canvas_count);
  }
  return;
}


// Function: cmd_get

void cmd_get(int param_1)

{
  int *piVar1;
  long lVar2;
  int iVar3;
  undefined8 *puVar4;
  long lVar5;
  ulong uVar6;
  int iVar7;
  int iVar8;
  
  if (canvas_count < 1) {
    puts("ERROR");
    return;
  }
  puVar4 = &canvases;
  while ((piVar1 = (int *)*puVar4, piVar1 == (int *)0x0 || (param_1 != *piVar1))) {
    puVar4 = puVar4 + 1;
    if (puVar4 == &canvases + canvas_count) {
      puts("ERROR");
      return;
    }
  }
  printf("GET %d\n");
  if (0 < piVar1[2]) {
    iVar3 = piVar1[1];
    iVar8 = 0;
    do {
      iVar7 = 0;
      if (0 < iVar3) {
        do {
          while( true ) {
            lVar2 = *(long *)(piVar1 + 4);
            lVar5 = (long)((iVar3 * iVar8 + iVar7) * 3);
            uVar6 = (ulong)((uint)*(byte *)(lVar2 + 1 + lVar5) << 8 |
                            (uint)*(byte *)(lVar2 + lVar5) << 0x10 |
                           (uint)*(byte *)(lVar2 + 2 + lVar5));
            if (iVar8 == 0 && iVar7 == 0) break;
            iVar7 = iVar7 + 1;
            printf(",0x%06X",uVar6);
            iVar3 = piVar1[1];
            if (iVar3 <= iVar7) goto LAB_0010177e;
          }
          iVar7 = iVar7 + 1;
          printf("(0x%06X",uVar6);
          iVar3 = piVar1[1];
        } while (iVar7 < iVar3);
      }
LAB_0010177e:
      iVar8 = iVar8 + 1;
    } while (iVar8 < piVar1[2]);
  }
  puts(")");
  return;
}


// Function: cmd_delete

void cmd_delete(uint param_1)

{
  uint *puVar1;
  int iVar2;
  undefined8 *puVar3;
  int iVar4;
  long lVar5;
  int iVar6;
  
  if (canvas_count < 1) {
    puts("ERROR");
    return;
  }
  puVar3 = &canvases;
  while ((puVar1 = (uint *)*puVar3, puVar1 == (uint *)0x0 || (param_1 != *puVar1))) {
    puVar3 = puVar3 + 1;
    if (puVar3 == &canvases + canvas_count) {
LAB_001017f5:
      puts("ERROR");
      return;
    }
  }
  lVar5 = 0;
  free(*(void **)(puVar1 + 4));
  if (0 < canvas_count) {
    do {
      puVar1 = (uint *)(&canvases)[lVar5];
      if ((puVar1 != (uint *)0x0) && (param_1 == *puVar1)) {
        free(puVar1);
        iVar2 = canvas_count;
        iVar4 = (int)lVar5;
        (&canvases)[iVar4] = 0;
        iVar6 = iVar2 + -1;
        if (iVar4 < iVar6) {
          memmove(&canvases + iVar4,&DAT_00104068 + iVar4,
                  (ulong)(uint)((iVar2 + -2) - iVar4) * 8 + 8);
        }
        canvas_count = iVar6;
        printf("OK %d\n",(ulong)param_1);
        return;
      }
      lVar5 = lVar5 + 1;
    } while (canvas_count != lVar5);
  }
  goto LAB_001017f5;
}


// Function: cmd_help

void cmd_help(void)

{
  puts("Canvas of Fear:");
  puts("  CREATE <id> <width> <height>     - Create canvas (max 50x50)");
  puts("  SET <id> <x> <y> <0xRRGGBB>     - Set pixel RGB (hex format)");
  puts("  GET <id>                         - Get all pixels as hex RGB");
  puts("  DELETE <id>                       - Delete canvas");
  puts("  GETALL                           - List all canvases");
  puts("  HELP                             - Show this help");
  puts("  EXIT                             - Quit program");
  return;
}


// Function: _fini

void _fini(void)

{
  return;
}

