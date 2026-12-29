# TLS 테스트 자료

`localhost.pem`과 공개된 `localhost-key.pem`은 로컬 TLS 검사 전용이다. 인증서의 SAN은 localhost와 127.0.0.1이며 테스트가 이 인증서를 명시적으로 신뢰한다. 제품 배포의 credential·인증서·개인 키로 사용하지 않는다.
