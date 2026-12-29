# Burnish Brand Assets

**Burnish** ([`tiger3p/burnish`](https://github.com/tiger3p/burnish), 분산 멀티-래프트 검색·벡터·다중 홉 관계 조인 엔진)의 공식 배포용 브랜드 SVG 정본입니다.

모든 파일은 **외부 폰트·`<mask>`·`<clipPath>` 의존성 0%** 의 순수 베이크 `<path>` 벡터로 제작되어 GitHub README, 웹/문서 UI, 파비콘, 네이티브 앱 아이콘에서 동일하게 렌더링됩니다.

## 파일 구성 (`burnish/`)

| 파일 | 용도 | 규격 / 색상 |
| --- | --- | --- |
| `burnish/burnish-mark.svg` | 웹·CSS·React·문서용 적응형 단독 심볼 | `128×128`, 단일 `<path>`, `currentColor` |
| `burnish/burnish-mark-light.svg` | 밝은 배경용 단독 심볼 | `128×128`, `#0F172A` |
| `burnish/burnish-mark-dark.svg` | 어두운 배경용 단독 심볼 | `128×128`, `#F8FAFC` |
| `burnish/burnish-app-icon-dark.svg` | 다크 앱 타일 / 파비콘 / GitHub 아바타 | `128×128`, `#090C14` (`rx=28`) + `#F8FAFC` |
| `burnish/burnish-logo-light.svg` | 밝은 배경용 가로 락업 (`Burnish`) | `64px` 높이, `#0F172A`, `Geist` 아웃라인 |
| `burnish/burnish-logo-dark.svg` | 어두운 배경용 가로 락업 (`Burnish`) | `64px` 높이, `#F8FAFC`, `Geist (-20 wght)` |

## 디자인 시스템 규격

- **컬러 (Pure Monochrome)**:
  - Light Ink: `#0F172A` (on `#FFFFFF` / `#F8FAFC`)
  - Dark Ink: `#F8FAFC` (on `#090C14` / `#000000`)
- **심볼 규칙**:
  - 외곽 벽 두께 통일 (`8.4 / 100` 기준), 단일 `<path fill-rule="evenodd"/>`
  - 최소 권장 크기: 단독 심볼 `16px`, 가로 락업 높이 `20px`
  - 최소 안전 여백(Clearspace): 심볼 높이(`H`)의 `0.25×` 이상 사방 확보
- **타이포그래피 & 광학 간격**:
  - 서체: **Geist** (SIL Open Font License 1.1 — SVG 내 순수 `<path>` 베이크)
  - 대소문자: **Title Case 고정** (`Burnish`), 다크모드 할레이션 보정(`-20 wght`, `+0.004em` 트래킹), 심볼–워드마크 광학 간격 `0.26× H`

## HTML / GitHub README 사용 예시

```html
<!-- GitHub 라이트/다크 자동 전환 -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/burnish/burnish-logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/brand/burnish/burnish-logo-light.svg">
  <img alt="Burnish" src="assets/brand/burnish/burnish-logo-light.svg" height="40">
</picture>
```
