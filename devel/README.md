# Comandi di sviluppo

Questi script aggiungono all'immagine locale versione, commit e indicazione di modifiche non committate. Se il checkout è pulito e punta a un tag `vX.Y.Z`, usano quella versione; negli altri casi identificano l'immagine come build di sviluppo.

```sh
./devel/build.sh
./devel/up.sh
```

In alternativa, `Makefile` raccoglie i comandi usati più spesso. Per pubblicare un'immagine di sviluppo in modo riproducibile, indica esplicitamente i file da includere nel commit e un messaggio Conventional Commit:

```sh
make dev-publish FILES="core/node_inventory.py README.md" MSG="fix: reduce duplicate registry checks"
```

Il target crea il commit, esegue `git push` sul branch corrente e poi costruisce e pubblica l'immagine multipiattaforma su GHCR con due tag: `dev-<commit>` per identificare la build e `devel` come alias mobile per la build di sviluppo più recente. Richiede un checkout pulito dopo il commit e l'accesso a GHCR già autenticato. Se il push Git o la build falliscono, la sequenza si interrompe al passaggio fallito. Non modifica `latest`, non crea una release e non aggiorna i container in esecuzione. Per pubblicare soltanto l'immagine di un commit già presente sul remoto: `make dev-image-push`.

Su un nodo di prova, configura il servizio perché usi `ghcr.io/daelmaselli/imageria:devel`; dopo ogni pubblicazione aggiorna il container con `docker compose pull && docker compose up -d`. Il tag `devel` è condiviso e punta sempre all'ultima build di sviluppo pubblicata.

Altri target: `make build`, `make up`, `make commit FILES="..." MSG="..."` e `make push`. `make help` mostra il riepilogo. `make build --push` non è il comando per pubblicare la versione di sviluppo: il Compose locale assegna il tag `latest`; usare `make dev-publish` o `make dev-image-push` per mantenere separati i tag di sviluppo.

Per una build manuale Compose resta disponibile. Le release ufficiali non si pubblicano da questi script: il workflow GitHub apre una PR di rilascio, e dopo il merge costruisce l'immagine multipiattaforma, la pubblica su GHCR e solo dopo rende pubblica la GitHub Release.

I commit devono seguire Conventional Commits (`feat`, `fix`, `docs`, ecc.). Prima della versione `1.0.0`, sia `feat` sia `BREAKING CHANGE` incrementano la minor, mentre `fix` incrementa la patch. La versione iniziale è `0.0.0`: il primo rilascio generato sarà `0.1.0`.

Per consentire a Release Please di aprire la PR, nelle impostazioni del repository abilita **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests**. Il token automatico di GitHub è usato per la PR e la pubblicazione GHCR; non servono segreti aggiuntivi.
