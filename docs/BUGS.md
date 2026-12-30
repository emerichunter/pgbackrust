# Bugs de PgBackRust

Attribution : seconde review indépendante, 27 décembre 2026 (tests reproductibles et messages
conservés dans l'historique du projet ; scripts adoptés sous `scripts/e2e/`).

État au 27 décembre 2026, commit `941ab98` (`main`). Comparé à pgBackRest 2.60.2 sur PostgreSQL 16, avec `archive_mode=on`.

Dans ce fichier, **C** désigne pgBackRest et **R** désigne PgBackRust. Les numéros 1 à 13 sont ceux du document de review. Les lignes de code valent pour `941ab98`.

**Ordre conseillé :** 1, 2, 3, 4, 6, puis 5, puis le reste. Un bug est clos quand un test e2e contre le vrai pgBackRest le couvre et passe. `verify` ne suffit pas : celui de C accepte les backups des bugs 1 et 2.

| # | Bug | Gravité | État |
| --- | --- | --- | --- |
| 1 | Backups chiffrés incrémentaux ou repris irrestaurables | Critique | Clos (round 83), `scripts/e2e/cipher.sh` |
| 2 | Backups avec tablespace irrestaurables | Critique | Clos (round 83), `scripts/e2e/tablespace.sh` |
| 3 | `archive-push` et `verify` refusent les vrais WAL | Critique | Clos (round A), `scripts/e2e/p5.sh` et `test-croise.sh` |
| 4 | `restore_command` invalide après une restauration | Critique | Clos (round B), `scripts/e2e/test-croise.sh`, `p4.sh`, `iso.sh` |
| 5 | Stockages distants et `repo1-host` ignorés en silence | Critique | À corriger |
| 6 | Pas d'expiration après un backup | Majeur | Clos (round D), `scripts/e2e/p4.sh` |
| 7 | `check` réussit sans archivage | Majeur | À corriger |
| 8 | `expire` plante sur un dépôt chiffré en format 5 | Majeur | Clos (round E), `scripts/e2e/cipher.sh`, `iso.sh`, `p4.sh` |
| 9 | Backup en ligne d'un dépôt chiffré refusé | Majeur | À corriger |
| 10 | Labels et logs toujours en UTC | Majeur | Clos (round C), `scripts/e2e/iso.sh` et `p4.sh` |
| 11 | `--recovery-option` plante | Majeur | À corriger |
| 12 | Commande `server` refusée | Majeur | À corriger |
| 13 | Fichier lz4 corrompu : plantage | Mineur | À corriger |
| 14 | Préfixe debug et trace faux | Mineur | À corriger |
| 15 | Le build exige un clone de pgBackRest | Mineur | À corriger |
| 16 | Un commentaire indenté dans `error.yaml` casse le build | Mineur | À corriger |
| 17 | Messages d'erreur coupés à 1 023 octets | Mineur | À corriger |
| 18 | Clippy échoue sur `crate-types` | Mineur | Corrigé au round 83, sauf la version de Rust à fixer |
| 19 | Tests liés à une machine, ou qui passent sans comparer | Mineur | À corriger |
| 20 | Un lien symbolique hors tablespace (`pg_wal`) fait planter le backup | Critique | Clos (round 83), tests de `crate-info` |
| 21 | Une seule option `--tablespace-map` est prise en compte | Majeur | À corriger |
| 22 | L'erreur d'une commande distante est parfois remplacée par une erreur de lecture | Mineur | À corriger |

## Critiques

### 1. Backups chiffrés incrémentaux ou repris irrestaurables

- **Reproduire :** dépôt en `aes-256-cbc`, full par C ou par R, modifier des données, incrémental par R, restaurer. Autre cas : tuer un full de R, le relancer, restaurer.
- **Constat :** le backup réussit et le `verify` de C aussi. La restauration échoue ensuite par C et par R (erreur 95 « unable to flush », ou 29 « zst error » avec C). Avec bundles et blocs, l'incrémental échoue dès le backup (erreur 95). Les mêmes cas sans chiffrement réussissent.
- **Cause :** `crates/crate-command/src/backup.rs:735` crée une nouvelle clé pour tout backup. À la reprise, le manifeste reçoit bien l'ancienne clé, mais `file_cipher`, utilisé pour chiffrer les fichiers, garde la nouvelle.
- **Attendu :** ne créer une clé que si aucun backup précédent n'est utilisé (`backup.c:244` dans C). Sinon prendre celle du manifeste précédent (`incr.c.inc:150`). Après une reprise, relire `file_cipher` depuis le manifeste.
- **À vérifier aussi :** le différentiel. Il semble suivre le même chemin, mais il n'a pas été testé.
- **Clos au round 83 :** un seul jeu de fichiers, une seule clé. `scripts/e2e/cipher.sh` restaure par C et par R l'incrémental, le différentiel (touché lui aussi), le full repris, et l'incrémental et le différentiel avec bundles et blocs. Test cargo : `a_backup_set_keeps_the_key_of_its_full_backup`, qui couvre aussi le format 6.
- **Limite :** les scénarios utilisent `--no-archive-check`, car le bug 9 empêche encore le backup en ligne chiffré avec contrôle d'archive.
- **Attention :** les backups concernés déjà créés par R sont à considérer comme perdus et à refaire.

### 2. Backups avec tablespace irrestaurables

- **Reproduire :** cluster avec un tablespace, backup par R (full, incrémental ou repris), restauration.
- **Constat :** le backup réussit et le `verify` de C aussi. C échoue avec `[025] unable to find 'pg_data/pg_tblspc/16384' in manifest link list`. R échoue avec `[047] unable to create path …/PG_16_202307071/PG_16_202307071`.
- **Cause :** construction du manifeste, `crates/crate-info/src/manifest.rs` (vers la ligne 2625). La cible écrite est `pg_tblspc/16384/PG_16_…` avec une destination, au lieu du lien `pg_data/pg_tblspc/16384`. Le chemin `PG_16_…` est doublé.
- **Attendu :** la même section des cibles et des liens que C pour le même cluster.

- **Clos au round 83 :** le bloc des liens de `manifest_build_info` suit `build.c.inc:336`. `scripts/e2e/tablespace.sh` compare les sections des cibles, des liens et des chemins à celles de C, puis restaure par C et par R un full, un incrémental et un full repris, sur un cluster à deux tablespaces. Tests cargo : `manifest_build_tablespaces` et `check_links_refuses_what_the_manifest_cannot_describe`.
- **Hors de la comparaison :** les noms d'utilisateur et de groupe, que R n'enregistre pas encore (`docs/DECISION_LEDGER.md`, D6).
- **Attention :** les backups avec tablespace déjà créés par R sont à considérer comme perdus et à refaire.

### 3. `archive-push` et `verify` refusent les vrais WAL

- **Reproduire :** `archive-push` d'un segment réel, ou `verify` sur un dépôt qui contient des WAL.
- **Constat :** erreur 46. C accepte le même segment. Conséquence : un backup en ligne expire (erreur 82) si R archive.
- **Causes, à corriger ensemble :**
  - `cfg_option_str_null` rend une chaîne vide au lieu de `None` quand `pg-version-force` est absent (`archive.rs:902`, `1354`, `2699`, et `crate-verify/src/verify.rs:1882`).
  - `crates/crate-postgres/src/wal.rs` lit `sysid` à l'offset 16 et la taille de segment à l'offset 24. Les bons offsets sont 24 et 32, à cause de l'alignement.
  - Le même fichier ne connaît que deux numéros magiques, mal attribués.
- **Numéros magiques attendus :** 9.6 `D093`, 10 `D097`, 11 `D098`, 12 `D101`, 13 `D106`, 14 `D10D`, 15 `D110`, 16 `D113`, 17 `D116`, 18 `D118`, 19 `D122`.
- **Test :** les tests unitaires de `wal.rs` fabriquent des en-têtes avec les mauvaises valeurs. Les remplacer par de vrais segments.

- **Clos au round A :** trois correctifs, chacun couvert par un test cargo au niveau de la valeur
  choisie, et prouvés contre le vrai binaire C (`2.61.0dev`).
  1. `cfg_option_str_null` renvoie désormais `None` quand l'option n'est pas définie, comme le
     pointeur `.string` NULL de `cfgOptionStrNull` (`config.c:838-849`). Avant, `pg-version-force`
     absent était lu comme une chaîne vide, donc comme une version forcée vide. Test :
     `test_cfg_option_str_null_is_none_when_unset` (`crate-config`).
  2. `crates/crate-postgres/src/wal.rs` lit `xlp_sysid` à l'offset 24 et `xlp_seg_size` à l'offset 32
     (l'alignement 8 octets de `XLogLongPageHeaderData` après les 20 octets de
     `XLogPageHeaderData`), et connaît les onze numéros magiques de
     `interface/version.vendor.h`. Tests : `test_pg_version_from_wal_magic_table` et
     `test_pg_wal_from_buffer_reads_real_long_header_offsets` (`crate-postgres`).
  3. Le contrôle d'archive du backup passait `None` comme passphrase pour lire `archive.info`
     (`crate-command/src/backup.rs`), donc un dépôt chiffré lisait du texte chiffré sans
     déchiffrement et rendait `[029] repository format not found`. Il passe maintenant la même
     passphrase que `backup.info` (`info_pass`), comme `cfgCipherSpecMain()` dans `backup.c:169`.
     La lecture d'`archive.info` pendant `backup` est couverte par `scripts/e2e/p5.sh` (step
     `R --repo1-bundle=y --repo1-block=y --type=full backup` après `C stanza-create` sur un dépôt
     chiffré) et non par un test cargo, car le chemin exige un PostgreSQL vivant.
  - `verify` accepte un dépôt qui contient des WAL, y compris un dépôt écrit par C. Test cargo :
    `verify_reads_a_wal_segment_with_a_real_header` (`crate-verify`) ; e2e :
    `scripts/e2e/test-croise.sh` (steps `repo written by c, verify by r` et
    `repo written by r, verify by c`) et `scripts/e2e/p5.sh` (steps `R verify`/`C verify`).
  - Correctif de performance en découle : le déchiffrement découpait le bloc précédent avec un
    `Vec::drain(..16)` un bloc à la fois (quadratique), ce qui figeait `verify` dès le premier WAL
    de 16 Mo. `emit_all_but_last_block` chiffre maintenant en un seul `drain`, comme le chemin
    encrypté (`crate-crypto`). Test : `large_raw_payload_round_trips`.
- **Comparaison octet à octet :** les `archive.info` et les WAL poussés d'un dépôt **chiffré**
  ne peuvent pas être identiques octet à octet au binaire C, parce que le sel d'encryption est
  tiré au hasard à chaque écriture (format 5 : `Salted__` + sel). Le contenu déchiffré, lui, est
  identique : C et R relisent mutuellement leurs `archive.info` et leurs WAL (voir les steps e2e
  ci-dessus), et un WAL poussé par R est re-fetché octet pour octet par C
  (`archive_push_oracle.rs`).

### 4. `restore_command` invalide après une restauration

- **Reproduire :** restauration par R, puis démarrage de PostgreSQL sans rien modifier.
- **Constat :** `postgresql.auto.conf` contient `restore_command = 'pgbackrest %f "%p"'`. PostgreSQL ne démarre pas, et le journal dit `could not restore file ... from archive: command not found` (`sh: 1: pgbackrest: not found`).
- **Cause :** `crates/crate-command/src/restore.rs` mettait le nom `pgbackrest` en dur et laissait les paramètres d'`archive-get` vides, alors que C compose `cfgOptionStr(cfgOptCmd)` (le défaut dynamique `bin` = `argv[0]`, le chemin absolu du binaire) suivi de `cfgExecParam(cfgCmdArchiveGet, cfgCmdRoleMain, optionReplace, true, true)`.
- **Attendu :** le chemin du binaire, la stanza, les options utiles et `archive-get %f "%p"`, comme `cfgExecParam` dans C.

- **Clos au round B :** le `restore_command` est composé comme la référence le compose. `write_recovery_config` lit désormais le binaire depuis `cfg_bin()` (argv[0], le défaut dynamique de `cmd`) et construit les paramètres avec `cfg_exec_param(archive-get, main, …, local=true, quote=true)`, en nullant les dix options qui n'ont pas à passer de `restore` à `archive-get` (`exec-id`, `job-retry`, `job-retry-interval`, `log-level-console`, `log-level-file`, `log-level-stderr`, `log-subprocess`, `log-timestamp`, `process-max`, `cmd`) comme `config.c.inc:87-98`. `local=true` est ce qui limite les options embarquées à celles de la ligne de commande (`--config`, `--pg1-path`, `--stanza`) au lieu de renvoyer toutes les options du fichier de conf (`repo1-path`, `log-path`, …). Deux corrections de fidélité en découlent : `cfg_exec_param` itère les options dans l'ordre alphabétique de l'énumération C (l'énumération Rust suit l'ordre du source YAML, où `stanza` précède `pg-path`), et le format `"%s %s %%f \"%%p\""` est reproduit à la lettre (l'ancien code oubliait l'espace avant `%f`). Tests cargo : `restore_command_composes_bin_config_pg_path_stanza` et `restore_command_preserves_inner_and_outer_quoting` (`crate-command`), `archive_get_exec_param_keeps_only_command_line_options` (`crate-config`).
- **Preuve :** `scripts/e2e/test-croise.sh plain 6100 ""` et `… bundle-block-zst 6110 …`, le step « start PostgreSQL after r restored c » passe ; la ligne écrite par R est `restore_command = '/…/r --config=…/c.conf --pg1-path=…/d_c --stanza=d archive-get %f "%p"'`, identique en forme à celle de C. `scripts/e2e/p4.sh` et `iso.sh` démarrent PostgreSQL après chaque restauration par R (full, PITR `--type=time`, incrémental chiffré) ; les seuls échecs restants sont l'expiration (bug 6) et les labels UTC (bug 10), hors de ce round.

### 5. Stockages distants et `repo1-host` ignorés en silence

- **Reproduire :** `stanza-create` avec `repo1-type=s3` (ou gcs, azure, sftp), ou avec `repo1-host`.
- **Constat :** la commande rend 0 et écrit sur le disque local, dans `repo1-path`. L'utilisateur croit sa sauvegarde distante.
- **Cause :** les crates de stockage ne sont pas des dépendances de `crate-command` ni du binaire, et `crate-command` n'utilise jamais `RepoHost`.
- **Attendu :** tout de suite, une erreur explicite. Ensuite, brancher les pilotes.

## Majeurs

### 6. Pas d'expiration après un backup

- **Reproduire :** `repo1-retention-full=1`, deux full par R.
- **Constat :** il reste 2 full, C en garde 1. Le dépôt grossit sans limite.
- **Cause :** `cmd_expire` n'est appelé que par la commande `expire`. C l'appelle après le backup dans `main.c`, si `expire-auto` est actif.
- **Clos au round D :** l'appel automatique manquant est maintenant fait. Dans `main.c:148-161`,
  un backup réussi est suivi — si `cfgOptionBool(cfgOptExpireAuto)` est vrai (option
  `expire-auto`, défaut `true`, niée par `--no-expire`) — de la même séquence que C : `cmdEnd(NULL)`
  pour clore le backup, bascule de l'identité de commande vers `expire`
  (`cfgCommandSet(cfgCmdExpire, cfgCmdRoleMain)`), réouverture du fichier de log
  (`cfgLoadLogFile()`), `cmdBegin()` pour la ligne « expire command begin », effacement du
  pourcentage de complétion dans le verrou du backup (`cmdLockWriteP()`), puis `cmdExpire()`. Le
  port est `crate_command::backup::cmd_expire_auto`, appelé par le binaire après `cmd_backup()` ; le
  `cmd_end` final est émis par la boucle de vie comme `exitSafe()` le fait dans C. La logique de
  rétention elle-même (round 80) n'est pas modifiée. `--no-expire` et `--set` gardent exactement le
  comportement de C. Test cargo : `expire_auto_trigger_honors_expire_auto` (`crate-command`), qui
  vérifie que le déclencheur est un no-op sous `--no-expire` (la commande reste `backup`) et que la
  porte lit `true` par défaut. Preuve de bout en bout : `scripts/e2e/p4.sh` (step
  `R --repo1-retention-full=1 --type=full backup`, puis comptage des labels conservés) — un seul full
  conservé, pas deux.

### 7. `check` réussit sans archivage

- **Reproduire :** `archive_command = '/bin/true pgbackrest'`, puis `check`.
- **Constat :** C rend l'erreur 82, R rend 0.
- **Cause :** `crates/crate-command/src/check` ne force pas de bascule de WAL et n'attend pas son arrivée dans le dépôt.

### 8. `expire` plante sur un dépôt chiffré en format 5

- **Reproduire :** `expire` par R sur un dépôt chiffré créé par C, même avec `--dry-run`.
- **Constat :** panique sur l'assertion « format ≥ 6 ».
- **Cause :** `expire.rs:1608-1615` lance la rotation de clé sans vérifier le format, et `info_archive.rs:177` refuse le format 5.
- **À faire avant ou avec le bug 6 :** sinon l'expiration automatique plantera après chaque backup chiffré.

- **Clos au round E :** la rotation automatique appelée après un backup réussi (round D) atteignait
  pour la première fois le chemin de rotation sur un dépôt chiffré, et la panique était :
  `thread 'main' panicked at crates/crate-info/src/info_archive.rs:177:5: assertion
  'infoArchiveFormat(this) >= REPOSITORY_FORMAT_6' failed`, sortie 101, sur le backup incrémental
  par R d'un dépôt format 5 chiffré (`Salted__`) créé par C. La cause n'est ni le lecteur (le
  format lu est bien 5, comme le fichier l'indique, sous l'en-tête `Salted__`) ni l'écrivain : la
  référence elle-même ne tourne jamais ici. `expireArchiveCipherRotate()`
  (`src/command/expire/expire.c:1103-1112`) ne tourne la clé d'archive que si
  `infoArchiveFormat(infoArchive) >= REPOSITORY_FORMAT_6` ; en format < 6 il avertit (seulement
  quand `repo-cipher-rotate` n'est pas à sa source par défaut) et ne fait rien — un dépôt format 5
  n'a qu'une seule clé d'archive, migrée, irremplaçable. Le port manquait ce garde-corps et
  appelait directement `info_archive_cipher_rotate`, dont l'assertion faisait son travail en
  refusant le format 5. **Correctif :** `crates/crate-command/src/expire.rs` ajoute le garde
  `info_archive.format < REPOSITORY_FORMAT_6`, avec le même avertissement que C. Test cargo :
  `encrypted_format_5_repo_does_not_rotate_archive_key_on_auto_expire` (`crate-command`), qui
  écrit un `archive.info`/`backup.info` format 5 chiffré (aes-256-cbc, SHA-1, en-tête `Salted__`),
  vérifie que le lecteur lit le format 5, lance l'expiration automatique sans panique et confirme
  que `archive.info` reste en format 5 avec sa clé unique non tournée. Preuve de bout en bout :
  `scripts/e2e/cipher.sh cipher-bundle-block` (step `R --no-archive-check --type=incr backup`,
  sortie 0) et `scripts/e2e/iso.sh iso-enc` (même step, sortie 0), tous deux passant désormais ;
  `scripts/e2e/p4.sh p4` reste vert, donc l'expiration automatique du round D est préservée
  (`R --repo1-retention-full=1 --type=full backup` puis un seul full conservé).

### 9. Backup en ligne d'un dépôt chiffré refusé

- **Reproduire :** backup en ligne par R sur un dépôt chiffré, avec le contrôle d'archive actif.
- **Constat :** `[029] repository format not found`. Le backup passe avec `--no-archive-check`.
- **Cause :** non isolée. Le message vient de `crates/crate-info/src/lib.rs:298`. Commencer par la lecture d'`archive.info` pendant le contrôle d'archive.

### 10. Labels et logs toujours en UTC

- **Reproduire :** `TZ=Europe/Paris`, un full par C, puis un incrémental par R.
- **Constat :** l'incrémental de R est daté avant son full. Un full par R est refusé : `[106] new backup label … is not later than latest`.
- **Cause :** `set_local_offset_hook` (`crates/crate-log/src/time.rs:58`) n'est jamais appelé.
- **Attendu :** l'heure locale, changements d'heure compris.

- **Clos au round C :** le fournisseur de fuseau est installé au démarrage du processus. Le
  binaire déclare `tzset` et `localtime_r` dans `crate-system::os` (le module `unsafe` désigné,
  AGENTS.md R7) et expose `local_offset_seconds`/`local_offset_hook`, qui lisent `tm_gmtoff` après
  `localtime_r` — donc `TZ` et `/etc/localtime`, heure d'été comprise, sans nouvelle dépendance.
  `main` (et l'entrée du binaire `pgbackrust-server`) installe ce fournisseur via
  `set_local_offset_hook` avant toute écriture de label ou de log. Test cargo :
  `local_offset_seconds_reads_tz_with_daylight_saving` (`crate-system`), qui fixe `TZ=Europe/Paris`
  et vérifie `+3600` en hiver et `+7200` en été — il échouerait contre l'ancien défaut UTC.
- **Preuve :** `scripts/e2e/iso.sh` et `p4.sh` (avec `TZ=Europe/Paris`, posé par le harnais) ne
  rendent plus l'erreur 106, et les labels produits par R se comparent et s'ordonnent exactement
  comme ceux de C.

### 11. `--recovery-option` plante

- **Constat :** panique « option type Hash but String was requested ».
- **Cause :** `restore.rs:4096-4125` lit l'option comme une chaîne, puis la découpe sur les espaces. Une valeur avec des espaces serait donc aussi mal lue.
- **Attendu :** lire la table clé-valeur.

### 12. Commande `server` refusée

- **Constat :** « invalid command », alors que `crate-server` existe.
- **Cause :** `crates/pgbackrust/src/main.rs` ne traite pas `server`. Vérifier aussi `server-ping`.

## Mineurs

### 13. Fichier lz4 corrompu : plantage

- **Constat :** panique, code de sortie 101. C rend l'erreur 29.
- **Cause :** `crates/crate-io/src/compress/lz4.rs:175`.

### 14. Préfixe debug et trace faux

- **Constat :** `common/log.c:common/loglogInit:` au lieu de `common/log::logInit:`.
- **Cause :** `crates/crate-log/src/format.rs:146`. Il faut le nom de fichier sans son extension, puis `::`, puis la fonction.

### 15. Le build exige un clone de pgBackRest

- **Constat :** `error.yaml not found` sur un clone neuf, sans la variable `PGBACKREST_SOURCE`.
- **Attendu :** copier `error.yaml` dans le dépôt, avec sa provenance.

### 16. Un commentaire indenté dans `error.yaml` casse le build

- **Constat :** `expected a key, found ''`.
- **Cause :** `crates/crate-error/build.rs`, `split_key_value`. Une ligne qui devient vide sans son commentaire doit être ignorée.

### 17. Messages d'erreur coupés à 1 023 octets

- **Cause :** `ERROR_MESSAGE_MAX` (`crates/crate-error/src/lib.rs:71`). Le buffer de C fait 8 192 octets, donc 8 191 utiles.
- **Test :** un test actuel vérifie la mauvaise limite, il faut le changer aussi.

### 18. Clippy échoue sur `crate-types`

- **Constat :** 4 erreurs « loop variable `i` is used to index » avec cargo 1.100.1.
- **Attendu :** corriger, et fixer la version de Rust dans `rust-toolchain.toml`.
- **Round 83 :** clippy ne signale plus rien avec 1.100.1. `rust-toolchain.toml` reste à ajouter.

### 19. Tests liés à une machine, ou qui passent sans comparer

- **Constat :** 1 287 réussites et 26 échecs dans un environnement neuf. La plupart viennent de chemins en dur, comme `/var/lib/postgresql/16/frozen`. Quelques échecs restent inexpliqués (4 tests d'adresses réseau, 2 tests de la table des options).
- **Probable, non vérifié :** plusieurs tests `*_oracle` passent sans rien comparer quand pgBackRest est absent. Ils devraient échouer ou s'afficher comme ignorés.
- **Cluster de test :** l'exécuter avec `archive_mode=on`, un tablespace et un fuseau autre qu'UTC, puis démarrer PostgreSQL après chaque restauration.

## Trouvés au round 83

### 20. Un lien symbolique hors tablespace fait planter le backup

- **Reproduire :** `pg_wal` en lien symbolique vers un autre disque (`initdb --waldir`), puis un backup par R.
- **Constat :** débordement de pile pendant la construction du manifeste.
- **Cause :** la même que pour le bug 2. Le parcours relisait le dossier qui contient le lien au lieu de sa cible.
- **Clos au round 83 :** test cargo `manifest_build_links_outside_tablespaces`. Aucun scénario e2e ne le couvre.

### 21. Une seule option `--tablespace-map` est prise en compte

- **Reproduire :** restauration par R d'un cluster à deux tablespaces, avec deux options `--tablespace-map`.
- **Constat :** un des deux tablespaces garde son emplacement d'origine. R refuse alors de restaurer si ce dossier contient des fichiers (erreur 40). S'il est vide ou absent, la restauration peut y écrire.
- **Cause :** `hash_option` (`crates/crate-command/src/restore.rs`) ne lit qu'une paire clé-valeur. `--link-map` utilise la même fonction. Proche du bug 11.
- **Contournement :** `--tablespace-map-all`.

### 22. L'erreur d'une commande distante est parfois remplacée par une erreur de lecture

- **Reproduire :** `remote_command_exit_code_propagates` (`crates/crate-protocol/tests/remote_helper.rs`) sur une machine chargée : 5 échecs sur 40. Échec aux deux passages de la CI qui l'ont exécuté. Les six autres échecs du fichier en découlent (verrou empoisonné).
- **Constat :** erreur `file-read` au lieu du code et du message de la commande.
- **Cause :** `RemoteChild::check` (`crates/crate-protocol/src/helper.rs`) teste la fin du processus une seule fois, dès la fermeture de sa sortie. Le processus peut ne pas être encore terminé.
- **Attendu :** après la fermeture de la sortie, attendre brièvement la fin du processus.

## À décider, ce ne sont pas des bugs de portage

- **`repo-get` et `repo-rm` sortent du dépôt avec `../`.** pgBackRest 2.60.2 fait pareil. Le choix est entre la fidélité et un refus.
- **Nom du binaire.** C refuse un `archive_command` qui ne contient pas « pgbackrest » (erreur 68). Prévoir un lien symbolique pour l'exploitation mixte.

## Déjà corrigés

- Dates fausses dans les logs.
- Millisecondes sans zéros devant.

## Scripts

Les scripts de reproduction de la review sont adoptés dans `scripts/e2e/` (voir
`scripts/e2e/README.md`) : `run.sh` est le point d'entrée unique, `test-croise.sh` couvre les
bugs 4 et 9, `cipher.sh` le bug 1, `tablespace.sh` le bug 2, `iso.sh` les bugs 1 et 10, `p4.sh` les bugs 2 et 6, `p5.sh` les chaînes croisées, les
dépôts impairs et la commande `server`, et `setup.sh` crée le cluster avec archivage, tablespace
et un fuseau non UTC.
