## **CTF Write-up: Silent Archive**

### **Challenge Overview**

* **Category:** Forensic
* 
**Case ID:** IR CASE 2026-0311 


* 
**Description:** Incident response recovered a damaged bundle from an isolated workstation, consisting of two distinct trails: a pair of nearly identical camera captures and a deep chain of nested archives. 



### **Phase 1: Analyzing the "Twins" (Trail 1)**

The first trail involved two images: `cam_300.jpg` and `cam_301.jpg`. While they appeared identical, a `strings` analysis revealed hidden Base64 fragments within the files:

* **`cam_300.jpg`** contained `QWx3YXlzX2NoZWNrX2JvdGhfaW1hZ2Vz` (Decoded: *Always_check_both_images*).
* **`cam_301.jpg`** contained `MHI0bmczX0FyQ2gxdjNfVDRiU3A0Y2Uh` (Decoded: **`0r4ng3_ArCh1v3_T4bSp4ce!`**).

This decoded string served as the password for the next stage.

### **Phase 2: The Nested Archive Storm (Trail 2)**

The second trail started with `File2.tar`. Opening it revealed `999.tar`, which contained `998.tar`, and so on. To reach the bottom of this "Matryoshka" archive, a recursive extraction script was required. At the end of the chain, a password-protected archive named **`Noo.zip`** was recovered.

### **Phase 3: The Convergence**

Using the password found in Phase 1 (**`0r4ng3_ArCh1v3_T4bSp4ce!`**), `Noo.zip` was successfully decrypted. The archive contained two files:

1. `notes.md`
2. `NotaFlag.txt`

### **Phase 4: Whitespace Steganography**

Upon opening `NotaFlag.txt`, the file appeared empty or filled with random line breaks. However, highlighting the text revealed a specific pattern of **Spaces** and **Tabs** (Whitespace Steganography).

By treating **Spaces as `0**` and **Tabs as `1**`, the whitespace was converted into a binary string. Decoding this binary string into ASCII revealed the final flag.

---

### **Final Flag**

`utflag{d1ff_th3_tw1ns_unt4r_th3_st0rm_r34d_th3_wh1t3sp4c3}`