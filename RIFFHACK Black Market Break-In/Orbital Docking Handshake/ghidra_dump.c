
// Function: entry

undefined4 entry(void)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  char *pcVar5;
  size_t sVar6;
  ulong uVar7;
  undefined4 local_8c;
  char acStack_85 [32];
  undefined1 auStack_65 [13];
  char acStack_58 [64];
  long local_18;
  
  local_18 = *(long *)PTR____stack_chk_guard_100004000;
  _puts("Orbital Docking Handshake");
  _puts("Trace the handshake routine, recover the correct phrase, and align the approach window.");
  _puts("Hint for analysts: the shortest path is still the cleanest one.");
  _printf("Docking phrase: ");
  _fflush(*(FILE **)PTR____stdoutp_100004018);
  pcVar5 = _fgets(acStack_58,0x40,*(FILE **)PTR____stdinp_100004028);
  if (pcVar5 == (char *)0x0) {
    uVar1 = _puts("No phrase supplied.");
    uVar7 = (ulong)uVar1;
    local_8c = 1;
  }
  else {
    sVar6 = _strcspn(acStack_58,"\n");
    acStack_58[sVar6] = '\0';
    _printf("Alignment window: ");
    _fflush(*(FILE **)PTR____stdoutp_100004018);
    pcVar5 = _fgets(acStack_85,0x20,*(FILE **)PTR____stdinp_100004028);
    if (pcVar5 == (char *)0x0) {
      uVar1 = _puts("No alignment window supplied.");
      uVar7 = (ulong)uVar1;
      local_8c = 1;
    }
    else {
      _build_expected_phrase();
      iVar2 = _compute_grid_offset(auStack_65);
      iVar3 = _atoi(acStack_85);
      iVar4 = _compare_identity(acStack_58,auStack_65);
      if (iVar4 == 0) {
        uVar1 = _puts("Handshake rejected. Docking denied.");
        uVar7 = (ulong)uVar1;
        local_8c = 1;
      }
      else if (iVar3 == iVar2) {
        uVar7 = _print_flag(0,auStack_65,iVar2);
        local_8c = 0;
      }
      else {
        uVar1 = _puts("Alignment window rejected.");
        uVar7 = (ulong)uVar1;
        local_8c = 1;
      }
    }
  }
  if (*(long *)PTR____stack_chk_guard_100004000 - local_18 != 0) {
                    /* WARNING: Subroutine does not return */
    ___stack_chk_fail(*(long *)PTR____stack_chk_guard_100004000 - local_18,uVar7);
  }
  return local_8c;
}


// Function: _build_expected_phrase

void _build_expected_phrase(long param_1)

{
  byte bVar1;
  byte bVar2;
  ulong local_20;
  
  for (local_20 = 0; local_20 < 0xc; local_20 = local_20 + 1) {
    bVar1 = (&_obfuscated_phrase)[local_20];
    bVar2 = _mask_for(local_20);
    *(byte *)(param_1 + local_20) = bVar1 ^ bVar2;
  }
  *(undefined1 *)(param_1 + 0xc) = 0;
  return;
}


// Function: _compute_grid_offset

int _compute_grid_offset(long param_1)

{
  undefined8 local_18;
  undefined4 local_c;
  
  local_c = 0;
  for (local_18 = 0; *(char *)(param_1 + local_18) != '\0'; local_18 = local_18 + 1) {
    local_c = local_c + (uint)*(byte *)(param_1 + local_18) * ((int)local_18 + 3);
  }
  return local_c % 1000 + 200;
}


// Function: _compare_identity

bool _compare_identity(char *param_1,char *param_2)

{
  int iVar1;
  
  iVar1 = _strcmp(param_1,param_2);
  return iVar1 == 0;
}


// Function: _print_flag

void _print_flag(long param_1,char param_2)

{
  int iVar1;
  ulong local_58;
  byte abStack_3a [33];
  undefined1 local_19;
  long local_18;
  
  local_18 = *(long *)PTR____stack_chk_guard_100004000;
  for (local_58 = 0; local_58 < 0x21; local_58 = local_58 + 1) {
    abStack_3a[local_58] =
         (&_encoded_flag)[local_58] ^
         (char)local_58 * '\x05' + *(char *)(param_1 + local_58 % 0xc) + param_2;
  }
  local_19 = 0;
  _puts("Docking accepted. Flag:");
  iVar1 = _puts((char *)abStack_3a);
  if (*(long *)PTR____stack_chk_guard_100004000 - local_18 == 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  ___stack_chk_fail(*(long *)PTR____stack_chk_guard_100004000 - local_18,iVar1);
}


// Function: _mask_for

char _mask_for(char param_1)

{
  return param_1 * '\x11' + '\x1b';
}

