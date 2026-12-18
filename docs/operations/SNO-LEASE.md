# Renovação da lease no dev do SNO

O CronJob `sigilo-dev-lease` observa o PostgreSQL a cada minuto. Renova a lease a cada oito minutos, com validade de 14 minutos, ou logo que reconhece um reinício. A mudança da lease reinicia primeiro o núcleo e depois o Gateway, pois a aplicação valida a identidade do primário ao arrancar. Pode haver uma janela de indisponibilidade até ao ciclo seguinte e ao fim da substituição dos pods.

O checkpoint fica no ConfigMap `sigilo-active-lease`, no estado do OpenShift. Regista o UID da claim e o nome do volume associado, a geração do Sigilo, o identificador do PostgreSQL, a timeline, a posição de WAL já persistida e o hash dos 16 eventos mais recentes de cada fluxo de auditoria. O banco verifica as referências anteriores antes de aceitar uma nova hora de arranque. A conta da lease consulta uma função com retorno limitado às provas. O Job não altera dados da aplicação. A publicação da lease e do checkpoint usa a mesma atualização condicional do ConfigMap.

Esse checkpoint ajuda a detetar perda de continuidade. Ele é periódico e depende do estado independente do PostgreSQL. Um restauro que reproduza o mesmo volume, a mesma identidade e todos os pontos observados pode parecer um reinício. Em **qualquer restauro planeado**, incluindo snapshots ou PITR com reutilização do volume, use o bloqueio abaixo antes de tocar nos dados. Um evento que altere a geração, identidade, timeline ou vínculo de armazenamento, recue o WAL ou perca as referências de auditoria exige aprovação. O expurgo de referências entre observações também pode provocar uma recusa conservadora. Um restauro simultâneo do banco e do estado do OpenShift requer validação externa dos dois antes de reabrir.

## Aplicar ao dev existente

No contexto do SNO, a partir da raiz do repositório, rode:

```bash
python3 scripts/sno-lease/install.py install
oc -n sigilo-dev get cronjob sigilo-dev-lease
```

O instalador parte do primário previamente aprovado e reutiliza as imagens, a credencial PostgreSQL e o ServiceAccount do CronJob existente. Instala a função de prova e acrescenta somente leitura do ConfigMap de aprovação e da claim dedicada. O primeiro ciclo regista o checkpoint e consome a aprovação inicial.

## Restauro com aprovação explícita

1. Execute `python3 scripts/sno-lease/install.py restore-hold`. Confirme que o núcleo e o Gateway deixaram de estar prontos e que a rota já não serve tráfego. O bloqueio persiste durante o restauro.
2. Execute o restauro. Valide o volume, o primário e a auditoria recuperada. Se o processo exigir uma nova geração e invalidação de sessões e envelopes, faça essas etapas antes de aprovar.
3. Execute `python3 scripts/sno-lease/install.py identity` para ler a identidade do primário e a hora exata de arranque. Use esses valores no comando abaixo. A aprovação é usada uma vez.

   ```bash
   python3 scripts/sno-lease/install.py approve --generation '<geração>' --started '<hora exata>'
   ```

4. Confira o próximo Job e as réplicas do núcleo e do Gateway. As recusas são registadas nos contêineres `postgres-identity` e `renew`.

A chave `mode` do ConfigMap `sigilo-dev-primary` é administrada pelo operador. O renovador tem apenas permissão para a ler.

## Evidência do ensaio no SNO

Em 18 de dezembro de 2026, foi recriado apenas o pod `sigilo-pg-0`, mantendo a claim. A rota passou a responder HTTP 503 após 17 segundos. O Job agendado aceitou a continuidade e publicou a lease em cerca de 47 segundos. A rota respondeu HTTP 200 em 56 segundos a partir da recriação. A geração, a timeline e o UID da claim permaneceram iguais. Os 166 registos de metadados e os 648 eventos anteriores permaneceram presentes. Os hashes dos eventos anteriores coincidiram nos três fluxos, com 332 eventos de ciclo de vida, 246 de autenticação e 70 de administração.

Num segundo ensaio, foi aplicado o bloqueio de restauro no dev. Um Job agendado recusou renovar a lease e a rota devolveu HTTP 503. Após aprovação explícita do primário, a rota voltou a responder HTTP 200 em 33 segundos. O ensaio de bloqueio preservou o volume do dev. A promoção de um PostgreSQL restaurado por PITR foi testada numa fixture local, que confirmou a recusa de continuidade automática na nova timeline.
