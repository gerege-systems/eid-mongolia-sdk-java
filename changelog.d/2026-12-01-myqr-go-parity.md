### «Миний QR»: Go reference-ийн `verifyQR`-тэй дүрэм бүрээр тэнцүү (`EidQr.verify`)

- Юу: QR presentation (JWS + x5c)-ийн задлал ба шалгалтыг Go SDK-ийн `verifyQR`-тэй ижил шийдвэр, ижил алдааны кодтой
  болгосон. Дүрэм бүрийн хүснэгт PR-д.
- Security:
  - JSON: header / payload / `data` / `fields`-ийн түвшинд давхардсан гишүүн (escape-ийн дараах нэрээр ч) → татгалзана
    (өмнө нь payload-ийн давхардсан claim-ийн сүүлийнх нь хүчинтэй болдог байв); UTF-8 BOM нь хоосон зай биш; гишүүний
    утгын гүн ≤ 10000 (Go), шалгагч iterative — ямар ч оролт stack дуусгахгүй (өмнө нь 64).
  - base64url (header, payload, гарын үсэг) canonical байх ёстой — ашиглагдаагүй сүүлийн битүүд тэг биш бол татгалзана
    (JDK-ийн decoder тэдгээрийг үл тоодог тул нэг гарын үсэг олон текстээр хүлээн авагдах боломжтой байв).
  - Гинж: Go `x509.Verify`-ийн замын угсралт (backtracking, бүх зам, AKI/SKI зөвхөн эрэмбэ) — эхний олдсон зам мухардвал
    хүчинтэй өөр замыг алгасдаг байсныг засав; CA-ийн хүчинтэй хугацааг clock skew-гүй (leaf-ийн хугацаанд хавчсан цагаар)
    шалгана; qcStatements-ийг Go `encoding/asn1`-ийн дүрмээр задална.
  - Цаг: `iat` / `exp`-ийн int64 арифметик Go-тойгоо ижил (хэт их / бага утга `QR_EXPIRED` / `QR_NOT_YET_VALID`-ийн аль
    нэгийг Go-той адил өгнө); `aud`-ийг Go `strings.EqualFold`-оор тулгана.
  - Итгэлийн тохиргоо (Go `NewValidator`): сул RSA түлхүүртэй anchor / intermediate, hex биш `allowedIssuerSkis` →
    `IllegalArgumentException` (JWS-ийг шалгахаас өмнө); SKI-ийн зай, `:`-ийг Go шиг хасна. `Trust.intermediates` null
    бол шигтгэсэн 02–04 (Go `CitizenIntermediatesPEM`; өмнө нь байгууллагын 05-ыг ч оруулдаг байв).
- Go-той таарахын тулд зөөлөрсөн (Go-ийн зан): хос үүсгээгүй surrogate escape (`\ud800`) нь алдаа биш, U+FFFD болно;
  үл мэдэх claim-ийн утга доторх давхардсан нэр, гүн (≤ 10000) зөвшөөрөгдөнө; qcStatement-ийн tag class-ийг шалгахгүй.
- Нийтийн API өөрчлөгдөөгүй. CA-ийн гаргасан хүчинтэй QR (header яг alg/typ/x5c, `iss` байгаа, `photo` байхгүй бол
  орхигдсон) өмнөх шигээ хүлээн авагдана (`myqr_vectors.json` 38/38).
- Хаана: `pades/EidQr.java`, шинэ `pades/QrJson.java` (зөвхөн QR-д, Go encoding/json-ийн семантик); тест
  `QrGoParityTest` (дүрэм тус бүр эерэг / сөрөг), `QrTest`.
- Шалгалт: PR CI (Linux + Windows, Java 17 / 21). Хувилбар: 0.3.1.
