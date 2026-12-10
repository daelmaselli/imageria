# Comandi di sviluppo

Questi script aggiungono all'immagine locale versione, commit e indicazione di modifiche non committate. Se il checkout è pulito e punta a un tag `vX.Y.Z`, usano quella versione; negli altri casi identificano l'immagine come build di sviluppo.

```sh
./devel/build.sh
./devel/up.sh
```

Per una build manuale Compose resta disponibile. Le release ufficiali non si pubblicano da questi script: il workflow GitHub apre una PR di rilascio, e dopo il merge costruisce l'immagine multipiattaforma, la pubblica su GHCR e solo dopo rende pubblica la GitHub Release.

I commit devono seguire Conventional Commits (`feat`, `fix`, `docs`, ecc.). Prima della versione `1.0.0`, sia `feat` sia `BREAKING CHANGE` incrementano la minor, mentre `fix` incrementa la patch. La versione iniziale è `0.0.0`: il primo rilascio generato sarà `0.1.0`.

Per consentire a Release Please di aprire la PR, nelle impostazioni del repository abilita **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests**. Il token automatico di GitHub è usato per la PR e la pubblicazione GHCR; non servono segreti aggiuntivi.
