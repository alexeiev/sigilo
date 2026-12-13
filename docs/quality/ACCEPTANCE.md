# Critérios de aceitação e qualidade

Estes critérios orientam a revisão de cada versão. A aprovação exige evidências dos cenários críticos de segurança, incluindo falhas e tentativas de repetição. Os [testes locais](../../CONTRIBUTING.md) cobrem parte da matriz. A homologação depende do ambiente e dos provedores habilitados.

## 1. Criptografia e core

| ID | Critério verificável | Evidência esperada |
| --- | --- | --- |
| CRYPTO-01 | Navegador e CLI cifram/decifram mutuamente usando AES-256-GCM; nenhum plaintext/chave na API | Vetores fixos sintéticos e integração real Go/WebCrypto; captura HTTP redigida |
| CRYPTO-02 | Chave 32B e nonce 12B gerados por CSPRNG; formatos estritos; tag de 16B; AAD/versionamento interoperáveis | Testes de validação e review de fonte; não substituir CSPRNG por teste estatístico |
| CRYPTO-03 | Chave incorreta, tag/nonce/ciphertext alterado, versão desconhecida e entradas excessivas falham sem revelar conteúdo | Testes negativos e fuzzing de parsers |
| CORE-01 | Usuário autenticado cria link; anon não cria; API só aceita envelope cifrado dentro dos limites | Integração e contrato |
| CORE-02 | TTL default, limites, TTL customizado desabilitado e política inválida são impostos pelo servidor | Boundary tests; casos min/max, omitido, zero, negativo, overflow |
| CORE-03 | GET/HEAD, previews, prefetch, abrir e fechar página não consomem; apenas POST explícito | E2E e teste de rotas |
| CORE-04 | 100 requisições simultâneas em múltiplos pods para um link válido: no máximo uma resposta com envelope; sem falhas induzidas exatamente uma | Integração com stores reais, Go race, relatório de respostas |
| CORE-05 | Expiração efetiva antes/durante lock, revogação/consumo concorrente, TTL não estendido, estado terminal nunca regride | Relógio controlado/skew, corrida, testes de transação |
| CORE-06 | Token inválido/adulterado não revela metadados; não há listagem de token/chave; tentativa de acesso via ID público falha | Teste negativo, tamanho/entropia, enumeração e comparação de respostas |
| CORE-07 | Criação, consumo autorizado, revogação, expiração, mudanças de políticas auditadas; evento crítico e estado commitam juntos | Teste de transações, falha de inserção de audit impede entrega |
| CORE-08 | Falhas em PENDING/SET/activation, timeout de criação, payload ausente e retry ambíguo não reativam nem prolongam segredo | Fault injection, logs saneados e verificação de TTL |

## 2. Autenticação e RBAC

Executar matriz por cada provedor habilitado; mocks não substituem teste em ambiente de homologação. Não habilitar provider IBM sem confirmação do produto e capacidades. Separar teste de usuário e de service principal.

| ID | Critério | Evidência |
| --- | --- | --- |
| AUTH-01 | Login/callback/logout válido para OpenShift SSO, Keycloak e IBM IAM habilitados; provider incorreto/desabilitado não funciona | OCP e IdPs de teste reais, documentação de configuração sem credenciais |
| AUTH-02 | OCP OAuth usa client dedicado, Code/PKCE e escopo mínimo; identidade/grupos confirmados. Token arbitrário `oc`/SA não aceito na API por padrão | Teste OAuth, origem/identidade, negativo de token sem binding |
| AUTH-03 | Keycloak/IBM OIDC: issuer/audience/azp/exp/nonce/alg corretos; rejeitar ID token na API, token expirado/inativo, assinatura inválida e tokens de outro provider | Fixtures + integração; teste de JWT e token opaco conforme capability |
| AUTH-04 | State/nonce/PKCE inválidos, callback repetido, CSRF, open redirect, sessão fixation, redirect com fragmento são bloqueados | E2E/browser e integração |
| AUTH-05 | User/Automation/Auditor/Admin têm exatamente permissões mapeadas; usuário A não lista/revoga B; grupos homônimos não escalam; recipient-bound rejeita outra identidade sem consumir | Matriz RBAC, IDOR e links autenticados quando habilitados |
| AUTH-06 | API token próprio expira, tem escopo, revoga imediatamente, não aparece em listagem e não excede papel; client credentials quando suportado | Testes de emissão/revogação e automação |
| AUTH-07 | Discovery/issuer fixos, CA inválida e IdP/API de identidade indisponível não permitem login ou acesso indevido; rotação JWKS segura | Mock de rede, TLS e integração |
| AUTH-08 | Logout, TTL e revalidação de sessão/grupos respeitam contrato; sem token persistido em browser; sem Authentik/ROPC | E2E, teste de revogação, inspeção dos builds/config |

## 3. Stores, HA e recuperação

| ID | Critério | Evidência |
| --- | --- | --- |
| STO-01 | Valkey sem AOF/RDB em disco, sem PVC, ACL restrita, TTL e noeviction; sync usa memória | Inspeção de configuração runtime, mounts, filesystem, testes de full sync; revisar swap/core dumps do node |
| STO-02 | PostgreSQL, backup, WAL, dumps, logs, traces, artefatos e cache HTTP não contêm payload (plaintext/ciphertext), chave ou token bruto | Dados sentinela sintéticos e busca controlada; relatório sem copiar conteúdo |
| STO-03 | Store cheio rejeita nova criação sem eviction de segredo válido; ausência de chave e indisponibilidade distinguidas internamente | Teste de limites e métricas |
| HA-01 | Queda do Valkey primário após GETDEL com réplica atrasada: mesmo que a chave reapareça, jamais segunda entrega | Fault injection com réplica real, transação de estado e replay de token |
| HA-02 | Queda do PostgreSQL primário antes/depois de commit, perda de quórum, split-brain simulado ou promoção sem commit garantido: sem reentrega; acesso bloqueado quando incerto | Teste do operador/topologia, fencing e promoção; evidência de sync e fail-closed |
| HA-03 | Falha entre commit do consumo e GETDEL, timeout de commit, falha durante resposta, proxy retry: nenhuma reabertura/segunda entrega | Kill de pod, injeção de timeout e verificação de estados |
| HA-04 | Restore/PITR de metadata antigo com réplicas/caches antigos: invalidar links e credenciais afetadas; antigos inacessíveis após retorno | Ensaio do runbook em ambiente descartável, restore e tentativa de replay |
| HA-05 | Restart total do Valkey perde segredos (comportamento esperado), sem recuperação por backup nem erro que os reative | Teste de restart, reconciliação, alerta |

## 4. Segurança de aplicação e operação

| ID | Critério | Evidência |
| --- | --- | --- |
| SEC-01 | Nenhum conteúdo, chave, token, cookie, OAuth code, URL completa, body em logs/APM/audit/router/CI | Teste sentinela e revisão da cadeia de observabilidade, incl. erros |
| SEC-02 | CSP efetiva, sem script externo/inline inseguro, escape de dados, no-store, no-referrer, frame-ancestors, nosniff, cookies e CSRF | Browser e scanner autorizado, inspeção de headers/build |
| SEC-03 | Rate limiting/quotas e limites de request reduzem brute force/DoS; erros não ecoam entrada | Testes de burst/oversize/fuzzing |
| SEC-04 | Fragmento nunca transmitido ao servidor/IdP, login do destinatário não o propaga, storage do browser sem chave, BFCache avaliado | E2E com inspeção de rede e storage; teste de redirects |
| SEC-05 | Audit/metadata RBAC, retenção e acessos de DB mínimos; eventos críticos não editáveis por usuários | Teste de grants, retenção e revisão de backup |
| OPS-01 | Containers executam SCC restricted-v2 com UID arbitrário, rootfs read-only quando aplicável; NetworkPolicy bloqueia tráfego não autorizado; TLS validado | Deploy em OCP homologação autorizado e testes de conectividade |
| OPS-02 | Builds reproduzíveis, SBOM, scan, secret scan, lockfiles, imagens assinadas/pinadas, sem credenciais em manifests | Evidência CI e review; nenhuma vulnerabilidade crítica/alta explorável sem aceite explícito |
| OPS-03 | Helm lint/template, probes, PDB, rolling update, métricas e alertas de indisponibilidade; sem bypass de HA | Teste de deploy/rollout e alertas em stg |
| UX-01 | PT/EN, PatternFly, responsividade, navegação por teclado, contraste e labels | E2E/accessibility review |
| UX-02 | Link aparece só na criação; reveal exige confirmação; mensagem de perda pós-consumo e aviso de cópia | E2E e teste manual, inclusive refresh |
| PERF-01 | Medir p50/p95/p99, throughput, RAM, saturação com payload e TTL representativos, e verificar invariantes sob carga | Relatório com ambiente, versões, workload e limites reais; metas definidas em G0 |

## 5. Ferramentas candidatas e execução

Go `go test ./...`, `go test -race ./...`, `go vet`, fuzzing; integração com PostgreSQL/Valkey reais em ambiente local isolado; Vitest, Testing Library, Playwright para frontend/E2E; validação OpenAPI e contratos; scans SCA/SAST/containers e SBOM; carga com k6 ou ferramenta aprovada. Não declarar comandos/testes executados antes de haver código. Fixar versões e validar compatibilidade com Podman/OpenShift. Testes destrutivos e scans ativos só em ambientes autorizados e descartáveis. Não usar segredos reais.

## 6. Definition of Done

Requisito/ADR rastreável, código revisado, teste automatizado, build reprodutível, docs atualizadas, sem exposição sensível, critérios críticos verdes. Relatório QA inclui versão/commit, ambiente, comandos, resultados, limitações, bugs, riscos e aceite. Falha de critério de segurança bloqueia release. Compatibilidade de IdP ou HA não testada é marcada como não validada, nunca como concluída. Release exige G5 e autorização separada de produção.
