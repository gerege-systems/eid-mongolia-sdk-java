### pades: hybrid-reference PDF (`/XRefStm`) — validator хүлээн авна, signer validator-ийн татгалзахыг зурахгүй

- **Өмнө:** `validatePdf` (`PdfView`) trailer-т `/XRefStm` бүхий бүх hybrid файлыг (Word/Office) бүтэц танигдаагүй гэж
  татгалздаг байв. Харин PAdES writer-ийн `PdfReader` `/XRefStm`-ийг нийлүүлдэг (хүснэгтийн мөр давуу), буруу `/XRefStm`-ийг
  (файлын гадна, xref stream биш, задрахгүй, давхацсан) чимээгүй алгасдаг, хүснэгт ба stream-ийн зөрчлийг шалгадаггүй байв →
  hybrid файлд гарын үсэг зурагдаад validator-т хүчингүй гарна.
- **Одоо:** validator ca-eidmongolia-mn `docs/specs/hybrid-xref.md`-ийн R1–R5-ийг Go reference-тэй 1:1 хэрэгжүүлнэ:
  `/XRefStm` нь файлын доторх `/Type /XRef` stream (xref stream-ийн бүх шалгалт), гинжийн өөр хэсэг/өөр `/XRefStm`-тэй
  давхцахгүй (R1); ижил дугаар хүснэгт ба stream-д өөр мөрөөр ашиглагдвал татгалзана, яг ижил мөр зөвшөөрөгдөнө (R2);
  нийлүүлэх дараалал: хүснэгтийн ашиглагдаж буй мөр, үгүй бол stream-ийнх (R3); stream-ийн free мөр хуучин объект нуувал
  татгалзана (R4); гарын үсгийн дараах hybrid хэсгийн stream мужийн ард хатуу задарч мөрүүд нь хүснэгтийн мөртэй ижил
  шалгагдана, `own` профайлд `/XRefStm` хориотой (R5). `PdfReader` iOS/Android reader-тэй ижил R1/R2/R4-ийг гарын үсэг
  зурахаас өмнө шалгаж (`PDF_INVALID`), нэмж hybrid файлд validator-ийн xref харагдац (`Engine.xrefViewOk`, INTERNAL)
  нээгдэхийг шаардана — xref stream-ийн хэлбэр/задлалт хүртэл validator-тэй ижил. `/Encrypt` татгалзалт хэвээр. Hybrid
  суурин дээр writer classic хэсэг (`/Prev`, `/XRefStm`-гүй) бичнэ (R6) — өөрчлөлтгүй.
- **Яагаад:** Office-ийн hybrid файл хүчинтэй байх ёстой, гэхдээ хуучин/шинэ уншигч өөр объект харах «shadow» нээгдэхгүй;
  манай signer зурж чадах hybrid файл бүр validator-т хүчинтэй байх ёстой («зурсан, гэхдээ хүчингүй» үгүй).
- **Хаана:** `pades/validate/PdfView.java` (`hybrid`, `xrefStream`, `open`), `PdfObjects.java` (`XrefSection`),
  `Classifier.java` (`structure`), `Engine.java` (`xrefViewOk`), `pades/PdfReader.java` (`open`, `XrefEntry.same`);
  тест `validate/HybridXrefTest.java`, `HybridXrefReaderTest.java`; fixture `src/test/resources/hybrid-xref/`
  (ca-eidmongolia-mn `server/internal/validate/testdata/hybrid-xref/`-ээс байт-ижлээр, `SOURCE` = reference commit).
- **Шалгасан:** PR-ийн CI (`./gradlew build`): 01–09 fixture бүрийн README-ийн дүн (validator open/reject, 02 signatures-only
  1 гарын үсэг, 07/08 өөрчлөлт), reader ба validator-ийн accept/reject ижил, 01 дээр бичсэн revision нээгдэнэ, татгалзах
  fixture-т `prepare` `PdfException`. Локалд build/test ажиллуулаагүй.
