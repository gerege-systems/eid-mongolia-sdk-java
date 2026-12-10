### seal: `SealService.sealBatch` — `POST /seal/{orgEtsi}/batch`

- **Өмнө:** digest бүрд нэг `seal(...)` дуудлага (HTTP хүсэлт бүр тусдаа, 300/мин хязгаарт digest бүр тоологдоно).
- **Одоо:** `sealBatch(orgEtsi, List<SealBatchItem>)` — 1–100 digest нэг дуудлагаар (`SealBatchItem(digest, hash, docId, revIndex)`),
  `SealBatchResult` (`signatures[i]` = `items[i]`-ийн гарын үсэг, гэрчилгээ нэг удаа). Гарын үсэг бүрийг e-Seal гэрчилгээгээр
  шалгана (`seal`-тэй ижил), тоо таарахгүй бол `Validation`. 0 эсвэл >100 item, буруу digest урт / docId / revIndex нь хүсэлт
  явуулахгүйгээр `IllegalArgumentException`. Шинэ: `Routes.SEAL_BATCH`, `EidErrorCodes.SEAL_BATCH_TIMEOUT` (503, 60 сек, юу ч
  тамгалагдаагүй), `SealService.MAX_BATCH`. Бүгд-эсвэл-юу ч үгүй: 400 REQUEST_INVALID `items[i]: …`.
- **Яагаад:** CA `POST /seal/{orgEtsi}/batch`-ийг 2026-12-10-нд идэвхжүүлсэн (ca-eidmongolia-mn PR #167); discovery `seal.seal_batch`.
- **Хаана:** `src/main/java/mn/eidmongolia/eid/{SealService,SealBatchItem,SealBatchResult,Routes,EidErrorCodes}.java`,
  `src/test/…/{SealServiceTest,ContractTest,HttpErrorTest}.java`, README ×3.
- **Шалгасан:** CI (локал build/test ажиллуулаагүй).
