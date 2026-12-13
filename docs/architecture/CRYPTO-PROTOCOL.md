# Protocolo criptográfico Sigilo v1

Status: Proposed · 2026-12-08. Contrato entre navegador, CLI e API. Vetores públicos sintéticos, exclusivos de teste.

## Envelope e AAD

| Item | Regra normativa v1 |
| --- | --- |
| Plaintext | Texto UTF-8 válido, 1 a 16.384 bytes, sujeito ao limite administrativo inferior. Preservar Unicode e quebras de linha sem normalização. Não adicionar BOM. Um BOM intencional de entrada faz parte do conteúdo e deve ser preservado pelo decoder. Rejeitar surrogate isolado e UTF-8 malformado antes de cifrar/mostrar. |
| Algoritmo | AES-256-GCM. Chave de 32 bytes e nonce de 12 bytes, amostrados independentemente por CSPRNG para cada nova cifra. Tag de 128 bits. |
| AAD | Exatos 9 bytes ASCII/UTF-8 de `sigilo:v1`, hex `736967696c6f3a7631`. Sem NUL, BOM ou LF. |
| Envelope | Objeto JSON fechado com `crypto_version` inteiro `1`, `algorithm` literal `AES-256-GCM`, `nonce` e `ciphertext`. O campo `ciphertext` codifica `C || T`, com a tag nos últimos 16 bytes. |
| Encoding | Base64url RFC 4648, sem padding, sem espaços, alfabeto ASCII, comprimento exato quando fixo. Bits finais canônicos. Decodificar estritamente e exigir recodificação idêntica. Nonce tem 16 caracteres e ciphertext 23 a 21.867 (17 a 16.400 bytes decodificados). |
| Framing | Limite de 24 KiB para corpo de criação e 1 KiB para consumo, antes de parsing. UTF-8 JSON estrito, sem membros duplicados, desconhecidos ou objetos concatenados. Sem compressão de requisição nem conversão de tipos. |

Navegador usa CSPRNG e `SubtleCrypto` em contexto seguro, `AES-GCM` com `iv`, `additionalData` e `tagLength: 128`. Go usa `crypto/rand`, `aes.NewCipher` e `cipher.NewGCM`, com `Seal`/`Open` e AAD idêntico. O cliente verifica tag e UTF-8 antes de renderizar ou escrever. Em falha não emite plaintext parcial. O servidor só valida formato, limites e versão. Não valida a tag e não consegue provar o que o criador cifrou. Metadados mutáveis e autorizações ficam no PostgreSQL, fora do AAD. Com chave independente de uso único, um envelope transplantado de outro link honesto falha na tag. O protocolo não assina identidade do remetente nem protege contra um frontend servido por um operador malicioso.

## Capacidade e link

O servidor gera token independente de 32 bytes via CSPRNG, guarda SHA-256 dos 32 bytes decodificados no primário e retorna a forma canônica somente após ativação confirmada. O cliente valida a URL HTTPS exata da origem configurada, com path `/s`, sem credenciais, query ou fragmento, e monta:

```text
https://sigilo.example.com/s#<consumption_token>.<decryption_key>
```

Dois componentes base64url canônicos de 43 caracteres separados por um ponto literal, sem percent-decoding. O parser trabalha com o fragmento bruto, remove-o da barra via `history.replaceState` também na entrada inválida e aborta se não conseguir removê-lo. O corpo de consumo leva apenas o token de consumo. A chave fica em memória local. O browser guarda os dois somente na aba de consumo até uso, abandono ou limpeza por navegação/BFCache. O modo autenticado inicia login por ação explícita em aba separada e URL fixa. A CLI usa stdin/pipe protegido para entrada e exige modo explícito para emitir conteúdo/link em automação, sem colocá-los em argv, ambiente ou logs.

Token sozinho pode inutilizar um link público mesmo sem chave. Prova de posse adicional fica fora de v1. Eventual evolução precisa de ADR e revisão criptográfica. Evitar retry automático e reaproveitamento de chave, nonce ou envelope em nova criação. A mesma chave nunca é recifrada, inclusive após erro ambíguo. Uma versão incompatível precisa de decoder/AAD próprios e negociação de rollout. Versões desconhecidas falham fechadas e nunca caem para plaintext.

## Vetores AES-256-GCM

AAD em ambos: `736967696c6f3a7631`. Cada implementação deve cifrar e decifrar ambos os vetores.

| Campo | V1-A | V1-B |
| --- | --- | --- |
| Plaintext UTF-8 hex | `536967696c6f` | `61c3a7c3a36f20f09f94900a` |
| Chave base64url | `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8` | `QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8` |
| Nonce base64url | `ICEiIyQlJicoKSor` | `YGFiY2RlZmdoaWpr` |
| C e tag em hex | `8153c11900f7cfdc4363dfdaf7870073dd342d830c04` | `cdebaec6a4fbb0569615e93c07825b5cfe23f212cca28176811b1928` |
| `ciphertext` base64url | `gVPBGQD3z9xDY9_a94cAc900LYMMBA` | `zeuuxqT7sFaWFek8B4JbXP4j8hLMooF2gRsZKA` |

Casos negativos: modificar um bit de AAD, IV, tag, C ou chave. Truncar tag. Trocar chave com outro vetor. Versão diferente. Padding, bits finais não canônicos, separador extra, entrada grande e UTF-8 inválido. Os testes de integração ainda devem provar interoperabilidade com navegador real e CLI, sem transporte de chave pelo backend. [Web Cryptography Level 2](https://www.w3.org/TR/webcrypto/) · [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648) · [Go crypto](https://pkg.go.dev/crypto/cipher).
