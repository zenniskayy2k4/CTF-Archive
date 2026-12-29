
// Function: _createDoubleLinkedListItem

undefined4 _createDoubleLinkedListItem(undefined8 *param_1,undefined8 param_2)

{
  undefined8 *puVar1;
  undefined4 local_14;
  
  puVar1 = _malloc(0x18);
  if (puVar1 == (undefined8 *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    puVar1[2] = param_2;
    puVar1[1] = 0;
    *puVar1 = 0;
    *param_1 = puVar1;
    local_14 = 0;
  }
  return local_14;
}


// Function: _destroyDoubleLinkedListItem

undefined4 _destroyDoubleLinkedListItem(long *param_1)

{
  undefined4 local_14;
  
  if ((param_1[1] == 0) && (*param_1 == 0)) {
    _free(param_1);
    local_14 = 0;
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _createDoubleLinkedList

undefined4 _createDoubleLinkedList(undefined8 *param_1)

{
  undefined8 *puVar1;
  undefined4 local_14;
  
  puVar1 = _malloc(0x18);
  if (puVar1 == (undefined8 *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    *puVar1 = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    *param_1 = puVar1;
    local_14 = 0;
  }
  return local_14;
}


// Function: _destroyDoubleLinkedList

undefined4 _destroyDoubleLinkedList(undefined8 *param_1)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 *local_28;
  
  local_28 = (undefined8 *)*param_1;
  do {
    if (local_28 == (undefined8 *)0x0) {
      _free(param_1);
      return 0;
    }
    puVar2 = (undefined8 *)local_28[1];
    local_28[1] = 0;
    *local_28 = 0;
    iVar1 = _destroyDoubleLinkedListItem(local_28);
    local_28 = puVar2;
  } while (iVar1 == 0);
  return 0xffffffff;
}


// Function: _addItemToListEnd

undefined8 _addItemToListEnd(undefined8 *param_1,undefined8 *param_2)

{
  if (param_1[2] == 0) {
    *param_1 = param_2;
    param_1[1] = param_2;
  }
  else {
    *param_2 = param_1[1];
    *(undefined8 **)(param_1[1] + 8) = param_2;
    param_1[1] = param_2;
  }
  param_1[2] = param_1[2] + 1;
  return 0;
}


// Function: _addStringToListEnd

undefined4 _addStringToListEnd(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined4 local_14;
  
  local_30 = 0;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _createDoubleLinkedListItem(&local_30,param_2);
  if (iVar1 == 0) {
    iVar1 = _addItemToListEnd(local_20,local_30);
    if (iVar1 == 0) {
      local_14 = 0;
    }
    else {
      local_14 = 0xffffffff;
    }
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _addItemToListHead

undefined8 _addItemToListHead(long *param_1,long param_2)

{
  if (param_1[2] == 0) {
    *param_1 = param_2;
    param_1[1] = param_2;
  }
  else {
    *(long *)(param_2 + 8) = *param_1;
    *(long *)*param_1 = param_2;
    *param_1 = param_2;
  }
  param_1[2] = param_1[2] + 1;
  return 0;
}


// Function: _addStringToListHead

undefined4 _addStringToListHead(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  undefined4 local_14;
  
  local_30 = 0;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _createDoubleLinkedListItem(&local_30,param_2);
  if (iVar1 == 0) {
    iVar1 = _addItemToListHead(local_20,local_30);
    if (iVar1 == 0) {
      local_14 = 0;
    }
    else {
      local_14 = 0xffffffff;
    }
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _removeFromList

undefined4 _removeFromList(undefined8 *param_1,char *param_2)

{
  int iVar1;
  long *local_30;
  
  local_30 = (long *)*param_1;
  while( true ) {
    if (local_30 == (long *)0x0) {
      return 0xffffffff;
    }
    iVar1 = _strcmp(param_2,(char *)local_30[2]);
    if (iVar1 == 0) break;
    local_30 = (long *)local_30[1];
  }
  param_1[2] = param_1[2] + -1;
  if (param_1[2] == 0) {
    *param_1 = 0;
    param_1[1] = 0;
  }
  else {
    if (*local_30 != 0) {
      *(long *)(*local_30 + 8) = local_30[1];
    }
    if (local_30[1] != 0) {
      *(long *)local_30[1] = *local_30;
    }
  }
  iVar1 = _destroyDoubleLinkedListItem(local_30);
  if (iVar1 != 0) {
    return 0xffffffff;
  }
  return 0;
}


// Function: _hash

long _hash(char *param_1)

{
  long local_10;
  char *local_8;
  
  local_10 = 0x1505;
  local_8 = param_1;
  while( true ) {
    if (*local_8 == 0) break;
    local_10 = local_10 * 0x21 + (long)(int)*local_8;
    local_8 = local_8 + 1;
  }
  return local_10;
}


// Function: _createBinItem

undefined4 _createBinItem(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  undefined8 *puVar1;
  undefined4 local_14;
  
  puVar1 = _malloc(0x10);
  if (puVar1 == (undefined8 *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    *puVar1 = param_2;
    puVar1[1] = param_3;
    *param_1 = puVar1;
    local_14 = 0;
  }
  return local_14;
}


// Function: _destroyBinItem

undefined8 _destroyBinItem(void *param_1)

{
  _free(param_1);
  return 0;
}


// Function: _createMapBin

undefined4 _createMapBin(undefined8 *param_1)

{
  void *pvVar1;
  undefined4 local_2c;
  undefined4 local_14;
  
  pvVar1 = _malloc(0x40);
  if (pvVar1 == (void *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    for (local_2c = 0; local_2c < 8; local_2c = local_2c + 1) {
      *(undefined8 *)((long)pvVar1 + (long)local_2c * 8) = 0;
    }
    *param_1 = pvVar1;
    local_14 = 0;
  }
  return local_14;
}


// Function: _destroyMapBin

undefined4 _destroyMapBin(void *param_1)

{
  int iVar1;
  int local_24;
  
  local_24 = 0;
  do {
    if (7 < local_24) {
      _free(param_1);
      return 0;
    }
    if (*(long *)((long)param_1 + (long)local_24 * 8) != 0) {
      iVar1 = _destroyBinItem(*(undefined8 *)((long)param_1 + (long)local_24 * 8));
      if (iVar1 != 0) {
        return 0xffffffff;
      }
      *(undefined8 *)((long)param_1 + (long)local_24 * 8) = 0;
    }
    local_24 = local_24 + 1;
  } while( true );
}


// Function: _createHashMap

undefined4 _createHashMap(undefined8 *param_1)

{
  int iVar1;
  int local_34;
  undefined8 local_30;
  void *local_28;
  undefined8 *local_20;
  undefined4 local_14;
  
  local_20 = param_1;
  local_28 = _malloc(0x80);
  if (local_28 == (void *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    for (local_34 = 0; local_34 < 0x10; local_34 = local_34 + 1) {
      iVar1 = _createMapBin(local_34 + -0x10,&local_30);
      if (iVar1 != 0) {
        return 0xffffffff;
      }
      *(undefined8 *)((long)local_28 + (long)local_34 * 8) = local_30;
    }
    *local_20 = local_28;
    local_14 = 0;
  }
  return local_14;
}


// Function: _destroyHashMap

undefined4 _destroyHashMap(void *param_1)

{
  int iVar1;
  int local_24;
  
  local_24 = 0;
  while( true ) {
    if (0xf < local_24) {
      _free(param_1);
      return 0;
    }
    iVar1 = _destroyMapBin(*(undefined8 *)((long)param_1 + (long)local_24 * 8));
    if (iVar1 != 0) break;
    local_24 = local_24 + 1;
  }
  return 0xffffffff;
}


// Function: _addToHashMap

undefined4 _addToHashMap(long param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 local_50;
  int local_44;
  long local_40;
  ulong local_38;
  undefined8 local_30;
  undefined8 local_28;
  long local_20;
  
  local_30 = param_3;
  local_28 = param_2;
  local_20 = param_1;
  local_38 = _hash(param_2);
  local_38 = local_38 % 0x10;
  local_40 = *(long *)(local_20 + local_38 * 8);
  local_44 = 0;
  while( true ) {
    if (7 < local_44) {
      return 0xffffffff;
    }
    if (*(long *)(local_40 + (long)local_44 * 8) == 0) break;
    local_44 = local_44 + 1;
  }
  iVar1 = _createBinItem(&local_50,local_28,local_30);
  if (iVar1 != 0) {
    return 0xffffffff;
  }
  *(undefined8 *)(local_40 + (long)local_44 * 8) = local_50;
  return 0;
}


// Function: _removeFromHashMap

undefined4 _removeFromHashMap(long param_1,char *param_2,undefined8 *param_3)

{
  int iVar1;
  ulong uVar2;
  long lVar3;
  int local_44;
  
  uVar2 = _hash(param_2);
  lVar3 = *(long *)(param_1 + (uVar2 % 0x10) * 8);
  local_44 = 0;
  while( true ) {
    if (7 < local_44) {
      return 0xffffffff;
    }
    if ((*(long *)(lVar3 + (long)local_44 * 8) != 0) &&
       (iVar1 = _strcmp((char *)**(undefined8 **)(lVar3 + (long)local_44 * 8),param_2), iVar1 == 0))
    break;
    local_44 = local_44 + 1;
  }
  if (param_3 != (undefined8 *)0x0) {
    *param_3 = *(undefined8 *)(*(long *)(lVar3 + (long)local_44 * 8) + 8);
  }
  *(undefined8 *)(lVar3 + (long)local_44 * 8) = 0;
  return 0;
}


// Function: _getFromHashMap

undefined4 _getFromHashMap(long param_1,char *param_2,undefined8 *param_3)

{
  int iVar1;
  ulong uVar2;
  long lVar3;
  int local_44;
  
  uVar2 = _hash(param_2);
  lVar3 = *(long *)(param_1 + (uVar2 % 0x10) * 8);
  local_44 = 0;
  while( true ) {
    if (7 < local_44) {
      return 0xffffffff;
    }
    if ((*(long *)(lVar3 + (long)local_44 * 8) != 0) &&
       (iVar1 = _strcmp((char *)**(undefined8 **)(lVar3 + (long)local_44 * 8),param_2), iVar1 == 0))
    break;
    local_44 = local_44 + 1;
  }
  if (param_3 != (undefined8 *)0x0) {
    *param_3 = *(undefined8 *)(*(long *)(lVar3 + (long)local_44 * 8) + 8);
  }
  return 0;
}


// Function: _createHashTable

undefined4 _createHashTable(undefined8 *param_1)

{
  int iVar1;
  undefined8 *puVar2;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30 [2];
  undefined8 *local_20;
  undefined4 local_14;
  
  local_20 = param_1;
  iVar1 = _createDoubleLinkedList(local_30);
  if (iVar1 == 0) {
    iVar1 = _createDoubleLinkedList(&local_38);
    if (iVar1 == 0) {
      iVar1 = _createHashMap(&local_40);
      if (iVar1 == 0) {
        puVar2 = _malloc(0x18);
        puVar2[1] = local_30[0];
        puVar2[2] = local_38;
        *puVar2 = local_40;
        *local_20 = puVar2;
        local_14 = 0;
      }
      else {
        local_14 = 0xffffffff;
      }
    }
    else {
      local_14 = 0xffffffff;
    }
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _destroyHashTable

undefined4 _destroyHashTable(undefined8 *param_1)

{
  int iVar1;
  undefined4 local_14;
  
  iVar1 = _destroyDoubleLinkedList(param_1[1]);
  if (iVar1 == 0) {
    iVar1 = _destroyDoubleLinkedList(param_1[2]);
    if (iVar1 == 0) {
      iVar1 = _destroyHashMap(*param_1);
      if (iVar1 == 0) {
        _free(param_1);
        local_14 = 0;
      }
      else {
        local_14 = 0xffffffff;
      }
    }
    else {
      local_14 = 0xffffffff;
    }
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _createHashTableIterKeys

undefined4 _createHashTableIterKeys(undefined8 *param_1,long param_2)

{
  undefined8 *puVar1;
  undefined4 local_14;
  
  puVar1 = _malloc(8);
  if (puVar1 == (undefined8 *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    *puVar1 = **(undefined8 **)(param_2 + 8);
    *param_1 = puVar1;
    local_14 = 0;
  }
  return local_14;
}


// Function: _createHashTableIterItems

undefined4 _createHashTableIterItems(undefined8 *param_1,long param_2)

{
  undefined8 *puVar1;
  undefined4 local_14;
  
  puVar1 = _malloc(8);
  if (puVar1 == (undefined8 *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    *puVar1 = **(undefined8 **)(param_2 + 0x10);
    *param_1 = puVar1;
    local_14 = 0;
  }
  return local_14;
}


// Function: _destroyHashTableIter

undefined8 _destroyHashTableIter(void *param_1)

{
  _free(param_1);
  return 0;
}


// Function: _addToHashTable

undefined4 _addToHashTable(undefined8 *param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 *local_20;
  undefined4 local_14;
  
  local_30 = param_3;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _createDoubleLinkedListItem(&local_38,param_3);
  if (iVar1 == 0) {
    iVar1 = _addItemToListEnd(local_20[2],local_38);
    if (iVar1 == 0) {
      iVar1 = _addToHashMap(*local_20,local_28,local_38);
      if (iVar1 == 0) {
        iVar1 = _addStringToListHead(local_20[1],local_28);
        if (iVar1 == 0) {
          local_14 = 0;
        }
        else {
          local_14 = 0xffffffff;
        }
      }
      else {
        local_14 = 0xffffffff;
      }
    }
    else {
      local_14 = 0xffffffff;
    }
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _getFromHashTable

undefined4 _getFromHashTable(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  long local_38;
  undefined8 *local_30;
  undefined8 local_28;
  undefined8 *local_20;
  undefined4 local_14;
  
  local_30 = param_3;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _getFromHashMap(*param_1,param_2,&local_38);
  if (iVar1 == 0) {
    if (local_30 != (undefined8 *)0x0) {
      *local_30 = *(undefined8 *)(local_38 + 0x10);
    }
    local_14 = 0;
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _removeFromHashTable

undefined4 _removeFromHashTable(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  long local_38;
  undefined8 *local_30;
  undefined8 local_28;
  undefined8 *local_20;
  undefined4 local_14;
  
  local_30 = param_3;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _removeFromHashMap(*param_1,param_2,&local_38);
  if (iVar1 == 0) {
    iVar1 = _removeFromList(local_20[1],local_28);
    if (iVar1 == 0) {
      iVar1 = _removeFromList(local_20[2],*(undefined8 *)(local_38 + 0x10));
      if (iVar1 == 0) {
        if (local_30 != (undefined8 *)0x0) {
          *local_30 = *(undefined8 *)(local_38 + 0x10);
        }
        local_14 = 0;
      }
      else {
        local_14 = 0xffffffff;
      }
    }
    else {
      local_14 = 0xffffffff;
    }
  }
  else {
    local_14 = 0xffffffff;
  }
  return local_14;
}


// Function: _iterGetItem

undefined4 _iterGetItem(long *param_1,undefined8 *param_2)

{
  undefined4 local_4;
  
  if (*param_1 == 0) {
    local_4 = 0xffffffff;
  }
  else {
    if (param_2 != (undefined8 *)0x0) {
      *param_2 = *(undefined8 *)(*param_1 + 0x10);
    }
    *param_1 = *(long *)(*param_1 + 8);
    local_4 = 0;
  }
  return local_4;
}


// Function: _iterHasItem

bool _iterHasItem(long *param_1)

{
  return *param_1 != 0;
}


// Function: _bail_out_400

int _bail_out_400(int param_1,char *param_2)

{
  int iVar1;
  size_t sVar2;
  
  ___strncpy_chk(param_2,
                 "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\nContent-Length: 135\r\n\r\n<!doctype html>\n<html lang=en>\n<title>400 Bad Request</title>\n<h1>Bad Request</h1>\n<p>Your request has been rejected by the proxy.</p>\n"
                 ,0x1000,0xffffffffffffffff);
  sVar2 = _strlen(param_2);
  _write(param_1,param_2,sVar2);
  iVar1 = _close(param_1);
  return iVar1;
}


// Function: _get_value_from_body

undefined4 _get_value_from_body(char *param_1,char *param_2,undefined8 *param_3)

{
  char *pcVar1;
  size_t sVar2;
  void *pvVar3;
  int iVar4;
  char *local_48;
  undefined4 local_14;
  
  pcVar1 = _strstr(param_1,"\r\n\r\n");
  if (pcVar1 == (char *)0x0) {
    local_14 = 0xffffffff;
  }
  else {
    pcVar1 = _strstr(pcVar1 + 4,param_2);
    if (pcVar1 == (char *)0x0) {
      local_14 = 0xffffffff;
    }
    else {
      sVar2 = _strlen(param_2);
      if (pcVar1[sVar2] == '=') {
        pcVar1 = pcVar1 + sVar2 + 1;
        local_48 = _strchr(pcVar1,0x26);
        if (local_48 == (char *)0x0) {
          local_48 = _strchr(pcVar1,0);
          local_48 = local_48 + -1;
        }
        iVar4 = (int)local_48 - (int)pcVar1;
        pvVar3 = _malloc((long)(iVar4 + 1));
        ___strncpy_chk(pvVar3,pcVar1,(long)iVar4,0xffffffffffffffff);
        *(undefined1 *)((long)pvVar3 + (long)iVar4) = 0;
        *param_3 = pvVar3;
        local_14 = 0;
      }
      else {
        local_14 = 0xffffffff;
      }
    }
  }
  return local_14;
}


// Function: _parse_body

undefined4 _parse_body(undefined8 param_1,undefined8 *param_2)

{
  int iVar1;
  ulong uVar2;
  undefined8 local_48;
  undefined8 local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 *local_28;
  undefined8 local_20;
  
  local_30 = 0;
  local_38 = 0;
  local_40 = 0;
  local_48 = 0;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _createHashTableIterKeys(&local_30,_g_illegal_vals_hash_table);
  if (iVar1 == 0) {
    iVar1 = _createHashTable(&local_38);
    while (iVar1 == 0) {
      do {
        uVar2 = _iterHasItem(local_30);
        if ((uVar2 & 1) == 0) {
          *local_28 = local_38;
          return 0;
        }
        iVar1 = _iterGetItem(local_30,&local_40);
        if (iVar1 != 0) {
          return 0xffffffff;
        }
        iVar1 = _get_value_from_body(local_20,local_40,&local_48);
      } while (iVar1 != 0);
      iVar1 = _addToHashTable(local_38,local_40,local_48);
    }
  }
  return 0xffffffff;
}


// Function: _check_request_for_illegal_vals

undefined4 _check_request_for_illegal_vals(undefined8 param_1,undefined8 param_2)

{
  int iVar1;
  ulong uVar2;
  char *pcVar3;
  char *local_48;
  char *local_40;
  undefined8 local_38;
  undefined8 local_30;
  undefined8 local_28;
  undefined8 local_20;
  
  local_30 = 0;
  local_38 = 0;
  local_40 = (char *)0x0;
  local_48 = (char *)0x0;
  local_28 = param_2;
  local_20 = param_1;
  iVar1 = _createHashTableIterKeys(&local_30,param_2);
  if (iVar1 == 0) {
    do {
      do {
        uVar2 = _iterHasItem(local_30);
        if ((uVar2 & 1) == 0) {
          _destroyHashTableIter(local_30);
          return 0;
        }
        iVar1 = _iterGetItem(local_30,&local_38);
        if (iVar1 != 0) {
          _destroyHashTableIter(local_30);
          return 0xffffffff;
        }
        iVar1 = _getFromHashTable(local_20,local_38,&local_40);
      } while (iVar1 != 0);
      iVar1 = _getFromHashTable(local_28,local_38,&local_48);
      if (iVar1 != 0) {
        _destroyHashTableIter(local_30);
        return 0xffffffff;
      }
      pcVar3 = _strstr(local_40,local_48);
    } while (pcVar3 == (char *)0x0);
    _destroyHashTableIter(local_30);
  }
  return 0xffffffff;
}


// Function: _run_proxy

void _run_proxy(void)

{
  undefined8 uVar1;
  int iVar2;
  int iVar3;
  size_t sVar4;
  undefined8 local_2060;
  int local_2054;
  int local_2050;
  int local_204c;
  char acStack_2048 [4096];
  char acStack_1048 [4096];
  sockaddr local_48;
  sockaddr sStack_38;
  long local_28;
  
  (*(code *)PTR____chkstk_darwin_100004000)();
  local_28 = *(long *)PTR____stack_chk_guard_100004010;
  local_2054 = -1;
  local_48.sa_len = '\0';
  local_48.sa_family = '\0';
  local_48.sa_data[0] = '\0';
  local_48.sa_data[1] = '\0';
  local_48.sa_data[2] = '\0';
  local_48.sa_data[3] = '\0';
  local_48.sa_data[4] = '\0';
  local_48.sa_data[5] = '\0';
  local_48.sa_data[6] = '\0';
  local_48.sa_data[7] = '\0';
  local_48.sa_data[8] = '\0';
  local_48.sa_data[9] = '\0';
  local_48.sa_data[10] = '\0';
  local_48.sa_data[0xb] = '\0';
  local_48.sa_data[0xc] = '\0';
  local_48.sa_data[0xd] = '\0';
  _bzero(acStack_2048,0x1000);
  local_2060 = 0;
                    /* WARNING: Ignoring partial resolution of indirect */
  local_48.sa_family = '\x02';
  uVar1 = local_48._0_8_;
  local_48.sa_data[0] = '\x1f';
  local_48.sa_data[1] = -0x70;
  local_48._0_8_ = uVar1;
                    /* WARNING: Ignoring partial resolution of indirect */
  _inet_pton(2,"127.0.0.1",local_48.sa_data + 2);
  local_204c = _socket(2,1,0);
  sStack_38.sa_family = '\x02';
  sStack_38.sa_data[2] = '\0';
  sStack_38.sa_data[3] = '\0';
  sStack_38.sa_data[4] = '\0';
  sStack_38.sa_data[5] = '\0';
  sStack_38.sa_data[0] = '\0';
  sStack_38.sa_data[1] = 'P';
  _bind(local_204c,&sStack_38,0x10);
  iVar2 = _listen(local_204c,100);
  if (iVar2 == 0) {
    do {
      while( true ) {
        while( true ) {
          _bzero(acStack_2048,0x1000);
          _bzero(acStack_1048,0x1000);
          local_2050 = _accept(local_204c,(sockaddr *)0x0,(socklen_t *)0x0);
          _read(local_2050,acStack_1048,0x1000);
          iVar2 = _parse_body(acStack_1048,&local_2060);
          if (iVar2 == 0) break;
          _bail_out_400(local_2050,acStack_2048);
        }
        iVar2 = _check_request_for_illegal_vals(local_2060,_g_illegal_vals_hash_table);
        if (iVar2 == 0) break;
        _bail_out_400(local_2050,acStack_2048);
        _destroyHashTable(local_2060);
      }
      local_2054 = _socket(2,1,0);
      iVar3 = _connect(local_2054,&local_48,0x10);
      iVar2 = local_2054;
      if (iVar3 == -1) {
        _bail_out_400(0,local_2050,acStack_2048);
        _destroyHashTable(local_2060);
      }
      else {
        sVar4 = _strlen(acStack_1048);
        _write(iVar2,acStack_1048,sVar4);
        _sleep(1);
        _read(local_2054,acStack_2048,0x1000);
        _close(local_2054);
        iVar2 = local_2050;
        local_2054 = -1;
        sVar4 = _strlen(acStack_2048);
        _write(iVar2,acStack_2048,sVar4);
        _close(local_2050);
        _destroyHashTable(local_2060);
      }
    } while( true );
  }
  if (*(long *)PTR____stack_chk_guard_100004010 - local_28 == 0) {
    return;
  }
                    /* WARNING: Subroutine does not return */
  ___stack_chk_fail(*(long *)PTR____stack_chk_guard_100004010 - local_28);
}


// Function: entry

undefined8 entry(void)

{
  _run_proxy();
  return 0;
}

