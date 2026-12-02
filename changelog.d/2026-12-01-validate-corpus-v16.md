### ValidatePDF corpus v16: Go v0.33.0-ийн цуцлалт ба PDF бүтцийн дүрэм (`EidPades.validatePdf`, `prepare`, `complete`)

- Юу: Go reference SDK v0.33.0-ийн PDF гарын үсгийн шалгалтын дүрмийг порт хийв; нийтийн API өөрчлөгдөөгүй. CA болон eID
  клиентүүдийн үүсгэсэн баримт өмнөх шигээ шалгагдана. Corpus: `src/test/resources/pades-validate` = `eid-mongolia-sdk-go`
  `571b39d51b7e` (v16, 112 тохиолдол; өмнөх 80 өөрчлөгдөөгүй).
- Өөрчлөгдсөн дүгнэлт (`validatePdf`, `complete`-ийн LTV цуглуулалт):
  - **CRL-ийн хүрээ** (RFC 5280 §6.3.3): CRL нь гэрчилгээг хамарсан үед л тооцогдоно — олгогч `cRLSign`-тэй; Issuing
    Distribution Point-ийн user-only / CA-only / attribute-only хүрээ, distributionPoint нэр гэрчилгээний CRL distribution
    point-той таарах; indirect CRL ашиглахгүй; үл мэдэх critical өргөтгөлтэй CRL / мөр ашиглахгүй; delta CRL,
    `onlySomeReasons`, шалтгаанаар хязгаарласан distribution point нь `revoked` харуулж болно, `good` хэзээ ч үгүй.
  - **Delegated OCSP responder**: гэрчилгээний олгогчийн гаргасан, `id-kp-OCSPSigning` ба `id-pkix-ocsp-nocheck`-тэй,
    хариуны producedAt-д хүчинтэй responder-ийн хариу л тооцогдоно; эс бөгөөс үл тооно (`revocation_unavailable` болж болно).
  - **TSA-ийн цуцлалт**: цагийн тэмдгийн байгууллагын гэрчилгээг гарын үсэг зурагчийнхтай адил, цагийн тэмдгийн цагт
    шалгана (олгогч аль ч байсан). Цагийн тэмдгээс ХОЙШ affiliationChanged / superseded / cessationOfOperation-оор цуцлагдсан →
    цагийн тэмдэг хүчинтэй; түүнд / өмнө, эсвэл өөр шалтгаанаар / шалтгаангүй → итгэхгүй (`timestamp_invalid`); тогтоогдоогүй
    → `revocation_unavailable`. Хэд хэдэн цуцалсан нотолгоо хамгийн эрт цаг ба түлхүүр алдагдсан төрлийн шалтгаанаар нэгтгэгдэнэ.
  - **Онлайн OCSP `unknown`** = хариугүй: дараагийн URL, CDP CRL, дараа нь баримтын DSS (гарын үсэг зурагч, CA, TSA-д ижил).
  - **Аюулгүй уншиж болохгүй DSS stream алгасагдана** (нотолгоо биш — `revocation_unavailable` эсвэл LTV дутуу болж болно):
    `/Length`, `/Filter`, `/DecodeParms` нь object stream доторх объект руу заасан; `/Filter` / `/DecodeParms`-д лавлагаатай;
    predictor-тэй; эсвэл 4 KiB-ээс том шууд бус `/Length` объекттой. ISO 32000-аас санаатайгаар хатуу. `complete` хуучин
    DSS-ийн ийм stream-ийг агуулгаар нь танихгүй (ижил нотолгоог дахин бичнэ, Go-той байт-ижил); `prepare` ийм тамганы
    дардасны stream-ийг уншихгүй (`PDF_INVALID`, уншигдахгүй дардастай адил).
- Шинээр `PDF_INVALID` (`prepare`, `sealPdf`, `suggestPlacement`, `complete`, `validatePdf`):
  - Object stream: бүх object stream-ийн (толгойн хос)² нийлбэр > 2^25 (нэг object stream-д ≤ 5 792 гишүүн); задлалтын ажил
    (гишүүн бүрд хүрэх задалсан байт + 32 × шахсан байт) > 2^33; нэг дамжлагын хил Σ хос × max(задалсан, шахсан) ≤ 2^30
    хэвээр; xref-ийн заасан `/Type /ObjStm` stream `/Extends`-тэй.
  - Predictor: ямар ч stream-ийн `/DecodeParms` `/Columns` шууд бүхэл 1…2^20 биш (xref stream-д 1…64), эсвэл `/Predictor`,
    `/Columns`, `/DecodeParms` массивын элемент лавлагаа.
- Мэдэгдэж буй хязгаар (Go-той ижил): 200 гишүүнээр хэсэглэсэн object stream-д 55 000-аас олон элементтэй маш том tag баримт
  → `PDF_INVALID`.
- CA операторт: цагийн тэмдгийн байгууллагын (TSA) гэрчилгээг ашиглахаа болихдоо superseded (4) эсвэл
  cessationOfOperation (5) шалтгаанаар цуцал (RFC 3161 §4); keyCompromise, unspecified эсвэл шалтгаангүй цуцлалт нь тэр
  гэрчилгээний гаргасан бүх цагийн тэмдэгт итгэхгүй болгоно.
- Java SDK-ийн өөрийн бэхжүүлэлт:
  - `PdfReader`-ийн predictor-ийг Go-ийн сан ба validator-ийн уншигчтай яг ижил болгов: зөвхөн `/Predictor 12` (PNG Up,
    1 + `/Columns` байтын мөр), `/Colors` / `/BitsPerComponent`-ийг үл тооно, бусад predictor → `PDF_INVALID` (Go panic).
    Өмнө нь `/Colors 2` гэх мэт параметртэй xref stream-ээс `prepare` Go-оос өөр xref хүснэгт уншиж болдог байв, мөн
    `/Colors 268435455` нь 1 GiB-ийн массив → `OutOfMemoryError` (`validatePdf`, `prepare`).
  - `PdfReader` нэг уншигчийн stream хуулах/задлах нийт ажил ≤ 256 MiB (бүтцийн шалгалт зөвхөн xref / object stream-ийг
    32 MiB-аар хязгаарладаг, бусад stream-ийг үгүй — олон жижиг zlib bomb); хязгаарт хүрвэл үйлдэл бүхэлдээ `PDF_INVALID`
    (алгасах/үргэлжлүүлэх газар байхгүй). **Go-оос хатуу (мэдэгдэж буй зөрүү):** Go-ийн хязгаар өөр (1.5 GiB задлалт,
    64 MiB унших) тул Go амжилттай боловсруулах зарим баримтад Java `PDF_INVALID` буцааж болно; `validatePdf`-ийн бүтцийн
    шалгалт ч энэ уншигчийг ашигладаг (xref / object stream-ийн 32 MiB-ийн хязгаарын улмаас тэнд хүрэх магадлал бага).
  - `/Length`-гүй stream-ийн `endstream` хайлт индексээр (өмнө нь объект тутамд файлын төгсгөл хүртэл — квадрат ажил
    `prepare`-ийн урьдчилсан уншилтад); үр дүн өөрчлөгдөхгүй.
  - CRL-ийн өргөтгөлийг DER-ийн хатуу уртын дүрмээр (Go cryptobyte) задална. OCSP хариунд хэд хэдэн гэрчилгээ байвал
    эхнийхийг л ашиглана (x/crypto/ocsp-тэй ижил; бусдыг задлахгүй).
  - Уншигчдыг Go-ийн сантай нэгтгэв: зөвхөн `FlateDecode` (`/Fl` товчлол Go-д уншигддаггүй); `/Filter`–`/DecodeParms`-ийн
    хэлбэр Go-ийнхоор (нэр шүүлтүүрт параметрийн массив, эсвэл шүүлтүүрийн массивт ганц толь → predictor-гүй); xref stream-ийн
    өгөгдөл дутуу, эсвэл `/Index`-ийн шаардах мөрүүдийн дунд PNG-Up биш (төрөл ≠ 2) / дутуу мөр → `PDF_INVALID` (Go
    `pngUpReader`: "malformed PNG-Up encoding"; өмнө нь хагас хүснэгтээр үргэлжилдэг байв).
  - Сөрөг / файлаас гадуурх офсет: `PdfLexer` сөрөг эхлэлээс `PdfException`; object stream-ийн `/First` + толгойн офсет
    (long арифметик) өгөгдлөөс гадуур → алдаа (өмнө нь int-ийн хальж `ArrayIndexOutOfBounds`). Xref мөр
    `-9223372036854775808 00000 n` (TS-д lexer гацдаг) Java-д шууд алгасагдана / татгалзана — тест хугацаагаар хязгаарлагдсан.
  - `complete`: хуучин DSS stream-ийг Go шиг эхний 4 MiB хүртэл л задална (өмнө нь 64 MiB хүртэл бүтнээр — zlib bomb-той
    хуучин DSS нь гарын үсэг зурсны дараа `SELF_VALIDATION_FAILED` болдог байв); Go-ийн уншигч setup дээр унадаг stream
    (дэмжигдээгүй шүүлтүүр / predictor, жишээ нь `/Predictor 1`) `complete`-д `SELF_VALIDATION_FAILED`, `validatePdf`-д
    `PDF_INVALID` (Go-той ижил; өмнө нь алгасдаг байв).
- Хаана: `internal/{CrlScope,Ocsp}.java`, `pades/{Structure,PdfReader,PdfLexer,PdfObj,StreamGuard,Dss,Precheck,Ltv,Appearance,StampPlacement,EidPades}.java`,
  `pades/validate/{Revocation,Evaluate,DReader,Extract}.java`; README (en/mn/zh) хязгаарын хэсэг.
- Шалгалт: тест `RevocationV16Test`, `DssGuardTest`, `StructureV16Test` (WorkLimit-ийн тархалт, predictor-ийн Go-тэй ижил
  байдал, 4 096 байтын хил хоёр уншигчид); `ValidatePdfGoldenTest` 112 тохиолдол; PR CI.
