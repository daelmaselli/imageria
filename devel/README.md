# Comandi di sviluppo

Il Compose principale descrive il servizio runtime comune a tutti i nodi e assegna il tag `devel`. La configurazione di build locale è separata in `docker-compose.dev.yml` e viene usata esplicitamente dal comando di build.

```sh
make build
make up
make push
```

- `make build` costruisce localmente `ghcr.io/daelmaselli/imageria:devel` dal checkout. L'immagine usa la piattaforma nativa dell'host di sviluppo.
- `make up` ricostruisce l'immagine e avvia o ricrea il servizio usando il Compose principale.
- `make push` costruisce e pubblica su GHCR il tag `devel` per `linux/amd64` e `linux/arm64`, usando il checkout corrente e i relativi metadati Git. Richiede Buildx e l'autenticazione GHCR. La build locale non viene caricata né riutilizzata: Buildx costruisce entrambe le piattaforme e pubblica il manifest multiarch.
- `make git-push` invia il branch Git corrente; è distinto dal push dell'immagine.
- `make commit FILES="..." MSG="fix: ..."` committa solo i file indicati con un messaggio Conventional Commit.
- `make dev-publish FILES="..." MSG="fix: ..."` crea il commit, ricostruisce dal checkout pulito, fa push del branch e pubblica l'immagine locale `devel`.

Sugli altri nodi si usa il solo `docker-compose.yml`, senza checkout del sorgente e senza override di build. Dopo aver pubblicato `devel`, aggiornare un nodo di prova con `docker compose pull && docker compose up -d`.

`make build` e `make up` restano locali e usano la piattaforma nativa. `make push` ricostruisce dal checkout per entrambe le piattaforme, così i nodi amd64 e arm64 possono usare lo stesso tag `devel`.

Le release ufficiali restano gestite dal workflow GitHub: la PR di rilascio aggiorna versione e changelog; dopo il merge il workflow costruisce e pubblica l'immagine multipiattaforma e crea la release.
