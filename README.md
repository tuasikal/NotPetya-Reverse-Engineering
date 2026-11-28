# NotPetya-Reverse-Engineering
Static binary reverse engineering notes, PE structure inspection, and detection considerations for NotPetya

## Identitas dan Hash Berkas

* Nama berkas: NotPetya.exe
* Ukuran biner: 399360 byte
* SHA-256: 63545fa195488ff51955f09833332b9660d18f8afb16bdf579134661962e548a

## Informasi Header dan Kompilasi

* Format dan arsitektur: PE32, x86 i386 32-bit, little-endian
* Subsistem: Windows GUI
* Bahasa dan konvensi: C, cdecl
* Waktu kompilasi: Wed Jan 16 15:40:23 2019
* Path PDB: C:\Users\PC\documents\visual studio 2010\Projects\NotPetya\Release\NotPetya.pdb
* GUID PDB: 4EA8A4DCFD334B54886592ABAD70E18A11
* Atribut keamanan dan struktur: nx true, pic true, canary true, signed false, relocs false, overlay false, crypto false

## Seksi PE32

* .text: offset 0x00000400, ukuran 0x4600, vaddr 0x00401000, izin -r-x
* .rdata: offset 0x00004a00, ukuran 0x5aa00, vaddr 0x00406000, izin -r--
* .data: offset 0x0005f400, ukuran 0xc00, vaddr 0x00461000, izin -rw-
* .rsrc: offset 0x00060000, ukuran 0xc00, vaddr 0x00463000, izin -r--
* .reloc: offset 0x00060c00, ukuran 0xc00, vaddr 0x00464000, izin -r--

## Impor API Utama

* KERNEL32.dll: CreateFileA, WriteFile, CloseHandle, GetFullPathNameA, ExpandEnvironmentStringsA, HeapAlloc, HeapFree, HeapCreate, HeapReAlloc, LoadLibraryW, GetCommandLineA, Sleep, EnterCriticalSection, LeaveCriticalSection, GetCurrentProcessId
* SHELL32.dll: ShellExecuteA

## Temuan String dan Resource

* Manifest di seksi .rsrc meminta requestedExecutionLevel dengan level requireAdministrator dan uiAccess false.
* Terdapat string bawaan Microsoft Visual C++ Runtime Library, format waktu dan tanggal seperti HH:mm:ss serta MM/dd/yy, dan referensi modul seperti KERNEL32.DLL, USER32.DLL, serta mscoree.dll.
* Seksi .rdata memiliki ukuran terbesar dengan campuran string runtime, tabel karakter, dan padding di akhir manifest.

## Pertimbangan Deteksi dan Mitigasi

* Awasi eksekusi biner PE32 yang meminta level requireAdministrator dari jalur non-standar seperti folder unduhan atau direktori sementara.
* Pantau pemanggilan API manipulasi berkas seperti CreateFileA dan WriteFile yang dikombinasikan dengan pemicu proses atau berkas eksternal melalui ShellExecuteA atau LoadLibraryW.
* Cocokkan hash SHA-256, metadata kompilasi, dan anomali struktur seksi dengan telemetri EDR serta aturan deteksi internal sebelum melakukan respons lanjutan.
