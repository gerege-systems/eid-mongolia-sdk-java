### Removed: `EidClient.share()` / `shareInfo()` — гарын үсэгтэй файлыг имэйлээр

- **Өмнө:** `share(ShareRequest)` (`POST /share`), `shareInfo()` (discovery-ийн `share` блок), `ShareRequest`, `ShareResult`,
  `ShareInfo`, `EidException.Share`, `EidErrorCodes.SHARE` ба share-ийн кодууд (`FILE_EMPTY` … `VALIDATOR_BUSY`), `Routes.SHARE`.
- **Одоо:** бүгд хасагдсан (breaking, 0.x minor). CA `POST /share`-ийг 2026-12-08-нд бүрэн устгасан (ca-eidmongolia-mn PR #152) —
  дуудвал 404.
- **Яагаад:** хэрэглэгчийн шийдвэр 2026-12-08 («байлгахгүй, шууд хас»).
- **Хаана:** `src/main/java/mn/eidmongolia/eid/{Share*.java (устсан),EidClient,EidErrorCodes,EidException,Routes,Dto}.java`,
  `src/test/…/{ShareTest.java (устсан),ContractTest.java,OrganizationPersonTest.java}`, README ×3.
- **Шалгасан:** CI (локал build/test ажиллуулаагүй).
