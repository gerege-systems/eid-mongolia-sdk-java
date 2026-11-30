### «Миний QR»: Go reference-тэй ижил шийдвэр, хатуу JSON (`EidQr.verify`)

QR presentation (иргэний өөрийн QUALIFIED SIGN түлхүүрээр зурсан JWS + x5c; payload-ийг CA угсардаг)-ийн задлал ба гинжийн
шалгалт Go SDK-ийн (хатуу JSON-той хувилбар) `verifyQR`-тэй ижил шийдвэр, ижил алдааны кодтой. Дүрэм бүрийн хүснэгт PR-д.

#### Security

- base64url (header, payload, гарын үсэг) canonical байх ёстой — ашиглагдаагүй сүүлийн битүүд тэг биш бол татгалзана
  (JDK-ийн decoder тэдгээрийг үл тоодог тул нэг гарын үсэг олон текстээр хүлээн авагдах боломжтой байв).
- JSON: payload / `data` / `fields`-ийн түвшинд давхардсан гишүүн (escape-ийн дараах нэрээр ч) татгалзана (өмнө нь payload-ийн
  давхардсан claim-ийн сүүлийнх нь хүчинтэй болдог байв); UTF-8 BOM хоосон зай биш; хос үүсгээгүй surrogate escape хаана ч
  (үл мэдэх claim дотор ч) хүлээн авагдахгүй; гүн ≤ 64 (гадна объект орно), шалгагч iterative — ямар ч оролт stack
  дуусгахгүй; `fields`-ийн түлхүүр CA-ийн `checkMyQRKey`-тэй ижил (U+FFFD хориотой). Буцаах `claimsJson` нь ямар ч хатуу
  JSON уншигчаар уншигдана.
- Гинж: Go `x509.Verify`-ийн замын угсралт (backtracking, бүх зам) — эхний олдсон зам мухардвал хүчинтэй өөр замыг алгасдаг
  байсныг засав; CA-ийн хүчинтэй хугацааг clock skew-гүй (навчны хугацаанд хавчсан цагаар) шалгана; qcStatements-ийг Go
  `encoding/asn1`-ийн дүрмээр задална.
- Цаг: `iat` / `exp`-ийн int64 арифметик Go-тойгоо ижил; `aud`-ийг Go `strings.EqualFold`-оор тулгана.

#### Changed — интеграторт нөлөөлөх

- **Итгэлийн тохиргоо одоо дуудлага бүрд шалгагдана:** `EidQr.Trust`-ийн anchor / intermediate-д сул RSA түлхүүртэй
  (< 2048 бит, тэгш эсвэл < 3 exponent) гэрчилгээ, эсвэл хоосон / hex биш `allowedIssuerSkis` мөр байвал `EidQr.verify`
  (ба `EidClient.qr()`-ийн `result` / `check` / `verify`) JWS-ийг шалгахаас өмнө `IllegalArgumentException` шиднэ (өмнө нь
  `QR_CHAIN_INVALID` эсвэл чимээгүй үл тоомсорлодог байв). Засах: trust pool-оос сул гэрчилгээг хасаж, SKI-г hex-ээр (`:` ба
  зай зөвшөөрнө) өгнө. Шигтгэсэн анхдагч итгэлд нөлөөлөхгүй.
- `Trust.intermediates` null бол шигтгэсэн 02–04 (Go `CitizenIntermediatesPEM`; өмнө нь байгууллагын 05-ыг ч оруулдаг байв —
  иргэний замд хэзээ ч ордоггүй).
- CA-ийн гаргасан хүчинтэй QR (header яг alg/typ/x5c, `iss` байгаа, `photo` байхгүй бол орхигдсон) өмнөх шигээ хүлээн
  авагдана (`myqr_vectors.json`). Нийтийн API-д гишүүн хасагдаагүй.
- Хаана: `pades/EidQr.java`, шинэ `pades/QrJson.java` (зөвхөн QR); тест `QrGoParityTest` (дүрэм тус бүр эерэг / сөрөг,
  гинжийн fail-closed шалтгаан бүр), `QrTest`, `SecurityRegressionTest`; README (3 хэл).
- Шалгалт: PR CI (Linux + Windows, Java 17 / 21). Хувилбар: 0.3.1.
