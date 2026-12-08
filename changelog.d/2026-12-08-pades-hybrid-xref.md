### pades: hybrid-reference PDF (`/XRefStm`) — validator хүлээн авна, signer xref-ийг validator-аас уншина

- **Өмнө:** `validatePdf` (`PdfView`) trailer-т `/XRefStm` бүхий бүх hybrid файлыг (Word/Office) бүтэц танигдаагүй гэж
  татгалздаг байв. PAdES writer-ийн `PdfReader` `/XRefStm`-ийг өөрийн дүрмээр нийлүүлж (хүснэгтийн мөр давуу), буруу
  `/XRefStm`-ийг чимээгүй алгасдаг, давхар мөр, объект 0, `/Size`-аас давсан мөр, хуучин хэсгийн `/Encrypt` г.м.-ийг
  шалгадаггүй байв → validator татгалзах файлд гарын үсэг зурагдаж болох («зурсан, гэхдээ хүчингүй»). Гарын үсгийн
  олборлолт (`DReader`) `/XRefStm`-ийн stream-д л бүртгэгдсэн объектыг хардаггүй байв.
- **Одоо:** validator ca-eidmongolia-mn `docs/specs/hybrid-xref.md`-ийн (PR #133, `365324d1`) R1–R5, R8-ийг Go reference-тэй
  1:1 хэрэгжүүлнэ: `/XRefStm` файлын доторх хатуу `/Type /XRef` stream, толь нь зөвхөн xref stream-ийн түлхүүр +
  trailer-тэй ижил `/Prev /Root /Info /ID`, stream `/Size` ≤ trailer `/Size`, хэсэг/stream-ийн эхлэл давтагдахгүй (R1);
  нэг хэсэгт хүснэгт ба stream-ийн мөр зөрөх, эсвэл хүснэгт free + stream in-use → татгалзана (R2); хүснэгтэд байхгүй
  дугаарыг stream-ээс (R3); stream-ийн free мөр хуучин объект нуувал татгалзана (R4); гарын үсгийн дараах хэсэгт
  `/XRefStm` аль ч профайлд өөрчлөлт (R5); объект 0 зөвхөн free, `1 N` subsection free-ээр эхлэхгүй, ObjStm агуулагч үе 0,
  xref stream-ийн мөрийн хязгаар, prod профайлд гарын үсгийн дараа шахсан Catalog үгүй (R8). `PdfReader` xref-ээ
  validator-ийн `PdfView`-ээс (`Engine.xref`, INTERNAL) авна — бүх файлд validator-тай яг ижил дүрэм (R1–R4, R7, R8,
  давхар мөр, `/Size`, аль ч хэсгийн `/Encrypt`), ижил объект. `DReader` hybrid файлд мөн validator-ийн xref-ийг ашиглана.
  `/Encrypt` татгалзалт хэвээр (signer `PDF_ENCRYPTED`). Word-ийн hybrid хэлбэр (`01`) нээгдэж, 02-ын mobile гарын үсэг
  broad ба own профайлд signatures-only.
- **Яагаад:** Office-ийн hybrid файл хүчинтэй байх ёстой, гэхдээ хуучин/шинэ уншигч (pdf.js) өөр объект харах «shadow»
  нээгдэхгүй; манай signer зурж чадах файл бүр validator-т хүчинтэй байх ёстой.
- **Хаана:** `pades/validate/PdfView.java` (`hybrid`, `xrefStream`, `open`, `section`, `objStm`), `PdfObjects.java`
  (`XrefSection`), `Classifier.java` (`structure`, `catalog`), `Engine.java` (`xref`), `DReader.java` (`hybridXref`),
  `pades/PdfReader.java` (`open`, `validatorXref`); тест `validate/HybridXrefTest.java`, `HybridXrefReaderTest.java`,
  `ParserHardeningTest.java`, `PageTreeTest.java` (шинэ хүснэгтийн free мөр хуучныг нууна, үл мэдэх төрөл татгалзана), `StructureV16Test.java` (`/Colors 2` predictor-той xref stream татгалзана); fixture `src/test/resources/hybrid-xref/` 01–31 (31 — R9 predictor: validator ба signer татгалзана; байт-ижил, `SOURCE` = reference commit).
- **Шалгасан:** PR-ийн CI (`./gradlew build`): fixture бүрийн README-ийн дүн (validator open/reject, 02 broad+own
  signatures-only, 07/08 бүх профайлд өөрчлөлт, 28 объект 5 уншигдахгүй), reader 01/02/04/07/24/28-ийг нээж бусдыг
  татгалзана, 01 дээр бичсэн revision validator-т нээгдэнэ. Локалд build/test ажиллуулаагүй.
