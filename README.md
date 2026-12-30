
# PS Portal 8.0.0 Q-HEN KMTB Tool

# ⚠️⚠️⚠️ Avís d'alt risc: S'ha de llegir abans de fer cap modificació / LLEGIU ABANS D'UTILITZAR ⚠️⚠️⚠️

> ## **No executeu les operacions d'escriptura `unlock` o `restore` tret que entengueu completament el que esteu fent i tingueu la capacitat de desmuntar el dispositiu, desoldar l'eMMC i rescatar un dispositiu bloquejat (bricked) amb un programador extern.**
>
> ## **Això és només una prova de concepte (PoC) i només s'ha verificat que funcioni al PS Portal 8.0.0 de l'autor (`bengal_515`, `8.0.0-20261116.r1-relkey-dwc-rel`).**
>
> - `unlock` i `restore` escriuen al KMTB dins de l'RPMB a través del TA Keymaster, modificant l'estat de desbloqueig del carregador d'arrencada, la clau d'usuari AVB i l'índex de retroactivitat.
> - Un firmware/build incorrecte, adreces de TA incorrectes, excepcions ROP/GOT, interrupcions d'escriptura o pèrdua de corrent poden fer que el dispositiu no s'iniciï.
> - No hi ha cap 'firehose' EDL, 'fastboot' per al carregador d'arrencada o via de recuperació de programari disponible públicament per a aquest dispositiu; per bloquejar-lo greument ('bricking'), normalment cal desmuntar-lo, desoldar l'eMMC o utilitzar un eMMC extern per llegir, escriure o recuperar el dispositiu.
> - No escriviu al dispositiu sense crear primer una còpia de seguretat local KMTB i confirmar que és llegible; no utilitzeu aquesta eina amb un altre firmware o en altres dispositius.
> - Les ordres d'escriptura estan bloquejades per defecte; l'escriptura només es durà a terme si s'indica explícitament `--i-understand-risk`.
>
> **POC NOMÉS. ÚS SOTA LA VOSTRA PROPIA RESPONSABILITAT. SI EL BLOCEU, POTSER HEU D'OBRIR EL DISPOSITIU I DESOLDAR L'eMMC PER RECUPERAR-LO.**

## Ús previst i exoneració de responsabilitat

Aquest projecte és una **prova de concepte (PoC) estrictament centrada en la seguretat** adreçada a la compilació específica PS Portal 8.0.0 esmentada anteriorment.

- Utilitzeu-lo només en dispositius que siguin de la vostra propietat o en els quals hàgiu estat autoritzats explícitament a fer proves.
- No és un servei d'alliberament general ni un producte suportat, i no es garanteix la compatibilitat, la seguretat ni la protecció contra el bloqueig permanent del dispositiu.
- Les operacions d'escriptura poden provocar que el dispositiu quedi inutilitzable (bricked), la pèrdua de dades, la invalidació de la garantia o una infracció de les lleis locals, les normes de la plataforma i les condicions del servei; els usuaris assumeixen tota la responsabilitat.
- L'autor no es fa responsable de cap dany al dispositiu, pèrdua de dades o conseqüència legal.
- Aquest repositori no conté `keyblobs` vinculats a dispositius, claus en text pla, còpies de seguretat de l'estat del dispositiu ni dades d'usuari; els fitxers generats durant l'execució sota `out/` només són aplicables al dispositiu que els va generar.
- Aquest projecte no està afiliat ni avalat per Sony, Qualcomm o Google. En publicar investigacions sobre vulnerabilitats basades en aquest projecte, si us plau, compleix les lleis aplicables i els requisits de divulgació del fabricant/de la plataforma.

## Visió general

Un conjunt d'eines per fer còpies de seguretat del KMTB (`ANDROID-BOOT!` DeviceInfo a RPMB) a la PS Portal 8.0.0 (`bengal_515`, `8.0.0-20261116.r1-relkey-dwc-rel`), així com per escriure i restaurar l'estat de desbloqueig de Q-HEN.

Tot el directori de l'eina és autònom: les fugides de TA heap, la descoberta d'adreces, la construcció de ROP, l'anàlisi de KMTB i les operacions de lectura/escriptura al dispositiu es carreguen totes des d'aquest directori, sense dependre de directoris de scripts externs i antics.

En finalitzar cada comanda, l'eina suprimirà `/data/local/tmp/qhen_kmtb` i `/data/local/tmp/kmtb_read` del dispositiu durant la fase de neteja; `qhen_kmtb` es tornarà a desplegar automàticament la propera vegada que s'executi l'eina.Tingueu en compte que `/data/local/tmp/kmtb_read` és simplement un fitxer heretat de versions anteriors que s'ha d'eliminar; aquesta eina ni el crida ni depèn d'ell (el `kmtb_read()` de `kmraw` és el nom d'un mètode de Python que s'utilitza per llegir el KMTB mitjançant la comanda `K R` de `qhen_kmtb`).

## Fitxers

- `qhen_kmtb.py`: L'únic punt d'entrada del costat de l'amfitrió (còpia de seguretat / desbloqueig / restauració / estat / primer arrencada).
- `qhen_kmtb`: L'únic binari aarch64 del costat del dispositiu; dins del mateix procés, proporciona simultàniament:
  - El canal ROP en brut de QSEECom (`serve`);
  - `K R`: Llegeix 4096 bytes del KMTB mitjançant la instrucció `READ_KM_DEVICE_STATE (0x202)` de la TA de Keymaster;
  - `K W`: Escriu al KMTB mitjançant `WRITE_KM_DEVICE_STATE (0x203)` i llegeix automàticament les dades de retorn.
- `qhen_kmtb.c`: Codi font binari del costat del dispositiu.
- `parse_kmtb.py`: Parser complet de KMTB, també emmagatzemat per separat a la carpeta d'eines.
- `testkey_rsa4096.avbpubkey`: Clau pública AVB RSA-4096 d'AOSP (1032 bytes) utilitzada per Q-HEN.
- `lib/`: Mòduls empaquetats de suport de filtratge ROP / TA (`kmportal.py`, `kmbootstrap.py`, `kmraw.py`, `kmrop.py`, `kmropctx.py`, etc.); `lib/kmbootstrap.py` s'encarrega de la generació, el filtratge, la verificació i l'emmagatzematge en memòria cau del keyblob del costat del dispositiu.
- `out/ecb_bothpad_blob.bin`: Un keyblob AES-128-ECB de 194 bytes utilitzat per a fuites de heap i primitives de lectura (generat automàticament en la primera execució i vinculat al dispositiu).
- `out/ecb_bothpad_key.json`: Un dump que correspon al text pla (metadades com ara `key_hex`, `key_sha256` i `blob_sha256`; també generat automàticament la primera vegada que s'executa).
- `backups/`, `logs/`, `cache/`: Snapshots del costat de l'amfitrió, registres i memòria cau de l'adreça boot_id generats durant l'execució (pot estar buit inicialment).

## Dependències

- El mòdul Python de l'amfitrió utilitza només la biblioteca estàndard, el mòdul `lib/` dins d'aquest directori i la biblioteca de tercers `cryptography`; no importa cap fitxer extern del directori `scripts` antic.
- Les dades vinculades al dispositiu consisteixen únicament en dos tipus generats durant l'execució: `AES keyblobs` i claus de text pla a `out/` (amb proves ENCRYPT/DECRYPT en temps real que utilitzen sumes de comprovació locals `blob_sha256`/`key_sha256` en cada operació) i `cache/boot_addresses.json` (emmagatzemat per `boot_id/build`).Aquests no són entrades estàtiques distribuïdes amb l'eina; es tornen a filtrar o es regeneren automàticament si falten, estan corruptes o si el boot_id canvia o prové d'un altre dispositiu, i no provocaran una indisponibilitat entre dispositius.

## Prerequisits

1. El dispositiu ha d'estar executant la versió `8.0.0-20261116.r1-relkey-dwc-rel` amb `ro.product.vendor.device=bengal_515`.
2. El dispositiu està actualment encès i té accés root temporal (DirtyFrag / `/data/local/tmp/dfroot` al dispositiu); `/data/local/tmp/su 0 -c id` retorna `uid=0`.
3. `android.hardware.security.keymint-service-qti` està en execució (l'escoltador 0x2000 de l'RPMB de KMTB està retingut pel HAL).
4. El mòdul `cryptography` està instal·lat en l'entorn Python de l'amfitrió.
5. L'amfitrió té `adb` instal·lat i proporciona el número de sèrie del dispositiu mitjançant una variable d'entorn o un argument de línia d'ordres.

L'eina no realitza una escalada de privilegis, ni instal·la l'`init_boot`, el `recovery`, el `vbmeta` o el `vbmeta_system` de Q-HEN. Simplement modifica l'estat del KMTB; la instal·lació de Q-HEN Direct i l'esborrat de dades encara requereixen passos posteriors.

## Ús

Executa la comanda següent al directori de l'eina; el contingut entre claudàtors angulars és un marcador de posició:

```powershell
$env:SERIAL = '<IP_PORTAL>:<PORT_ADB>'
# Si adb no està al PATH, també podeu establir: $env:ADB = '<ADB_EXECUTABLE>'
$py = '<PYTHON_WITH_CRYPTOGRAPHY>'

# Estat (només de lectura)
& $py -I .\qhen_kmtb.py status

# El següent s'executarà automàticament la primera vegada que s'executi (o quan els fitxers a `out/` faltin o siguin invàlids):
# GENERATE_KEY -> la lectura excessiva de l'objecte de destinació filtra la clau en clar -> verificació ENCRYPT/DECRYPT en temps real -> desar a out/

# Força la regeneració i l'exportació d'un nou conjunt de blobs/claus per dispositiu (sense llegir ni escriure al KMTB)
& $py -I .\qhen_kmtb.py bootstrap

# Fes una còpia de seguretat de l'KMTB actual a l'amfitrió
& $py -I .\qhen_kmtb.py backup

# Verifica la destinació de desxifratge Q-HEN a la qual s'ha d'escriure, però no escriu al dispositiu
& $py -I .\qhen_kmtb.py unlock --dry-run

# Còpia de seguretat -> Escriptura de l'estat de desbloqueig de Q-HEN -> Lectura de retorn per verificar
# Afegeix només `--i-understand-risk` si confirmes que entens els riscos i que ets capaç de desmuntar el dispositiu i desoldar l'eMMC per recuperar un dispositiu bloquejat
& $py -I .\qhen_kmtb.py unlock --i-understand-risk

# Restaurar: Llegeix `backups/latest.json` per defecte; també podeu especificar un fitxer
& $py -I .\qhen_kmtb.py restore --i-understand-risk
& $py -I .\qhen_kmtb.py restore --i-understand-risk --from .\backups\<BACKUP_FILE>
```

El número de sèrie del dispositiu també es pot passar fent servir `--serial <ADREÇA_IP_PORTAL>:<PORT_ADB>`; l'eina es negarà a executar-se si no s'ha establert `SERIAL` o `--serial`. `--adb` té prioritat sobre l'argument de la línia d'ordres, seguit per la variable d'entorn `ADB` i, a continuació, s'intenta fer servir `adb` al PATH o al camí local de l'Android SDK.

Altres paràmetres opcionals: `--backup-dir`, `--log-dir`, `--refresh-addresses`, `--refresh-bootstrap`, `--skip-build-check`, `--i-understand-risk`.`--refresh-bootstrap` es pot utilitzar juntament amb les ordres estàndard per forçar la generació d'un nou keyblob o clau; `--i-understand-risk` només és necessari per a les ordres d'escriptura reals (no per a les ordres `unlock` o `restore` en mode de prova).

## Generació i verificació automàtiques de keyblobs filtrats

Les fugues de heap i les primitives de lectura arbitràries requereixen un parell de "KeyMint keyblob + clau AES de text pla conegut". La eina ja no inclou un blob codificat en dur, ni codifica en dur la clau AES al codi font; això es completa automàticament en la primera execució:

1. Envia `GENERATE_KEY (0x2108)` a través del TA de KeyMint en execució, amb els atributs fixos següents: AES-128,ECB, `PURPOSE=[0,1]`, `PADDING=[64,1]`, `NO_AUTH_REQUIRED=1`, i sense `APPLICATION_ID`, per obtenir un `KMKD` keyblob de 194 bytes. El keyblob retornat pel TA està, al seu torn, empaquetat amb la clau mestra KeyMint del dispositiu.
2. Utilitzeu aquest nou keyblob com a objectiu per dur a terme una lectura fora de límits: primer, realitzeu una autoexploració geomètricament segura `S=O-0x1140`, després modifiqueu `BUFLEN` i `FINISH` forjant una crida a `GET_KEY_CHARACTERISTICS` per obtenir el text xifrat de la finestra del heap; posteriorment, descifra el text xifrat dins del TA mitjançant una operació `PURPOSE=1` amb el mateix bloc de clau i extreu la clau original de 16 bytes de la finestra verificant que `AES_K(P)==C`.
3. La eina inclou un conjunt de dissenys de heap verificats (`fill11+blocker+z2`, `fill12`, `fill8+blocker+z2`, etc.), que s'intenten per ordre. Els dissenys preconfigurats solen funcionar a la primera en un TA completament nou; no obstant això, si el TA s'ha utilitzat amb ordres anteriors, pot canviar a un nombre diferent de bytes de farciment, de manera que no s'hauria de confiar en un sol disseny de heap.
4. Després de la generació, realitzeu una prova en directe utilitzant les rutes estàndard `BEGIN/UPDATE/FINISH` d'ENCRYPT i DECRYPT per confirmar que el blob està disponible i que la clau coincideix; a continuació, utilitzant un fitxer temporal i `os.replace`, realitzeu una escriptura atòmica a `out/ecb_bothpad_blob.bin` i `out/ecb_bothpad_key.json`(incloent-hi `blob_sha256` i `key_sha256`).
5. Les execucions posteriors primer verificaran els fitxers locals, `blob_sha256` i `key_sha256`, i realitzaran una exploració en temps real; si els fitxers falten, estan corruptes o l'exploració falla, es regeneraran automàticament. Cada clau de farciment/bloqueig temporal generada s'elimina mitjançant `DELETE_KEY (0x210D)` en completar l'operació; només es reté la clau d'ajuda que s'està utilitzant actualment per evitar que l'acumulació de claus alteri la disposició del heap posterior.

Els keyblobs d'un dispositiu no s'han d'utilitzar en un altre dispositiu, ni els fitxers `out/` generats per un dispositiu específic s'han de distribuir com a recursos genèrics; en canviar de dispositiu, suprimiu els dos fitxers generats a `out/` i deixeu que l'eina els regeneri al dispositiu de destinació.

### Escriptura de contingut Q-HEN

`unlock` llegeix el KMTB actual, conserva tots els altres bytes de fàbrica i només realitza el següent:

```text
is_unlocked            0x00d  = 1
user_public_key_length 0x094  = 1032
user_public_key        0x098  = testkey_rsa4096.avbpubkey (l'espai de 2048 bytes es neteja primer a zero)
rollback_index[32]     0x898  = tots zeros
```

`is_unlock_critical` manté el seu valor original (el `provision_unlock_and_testkey_with` de Q-HEN no el estableix).  
Abans d'escriure, assegureu-vos que `kmtb_pre_unlock_*.bin` estigui desat i que s'hagi executat `fsync`; després d'escriure, les dades s'han de llegir de nou byte a byte per verificar la coherència. `restore` per defecte retorna a l'estat desat per l'`backup`/`pre_unlock` més recent; en restaurar, assegureu-vos que la cadena d'arrencada de destinació coincideixi amb l'estat del KMTB de destinació.

## Desplaçaments i reinicis

- Els desplaçaments de l'estructura KMTB segueixen el disseny fix especificat a l'oficial `DeviceInfo.h` d'ABL: `0x00d`, `0x094`, `0x098`, `0x898`, etc.; `parse_kmtb.py` analitza els camps complets.
- Les adreces base (imatge / libqsee / heap) per a cada arrencada de TA **no són fixes**: l'eina executa automàticament les primitives de fuita/lectura de l'heap de TA empaquetades a `lib/` per a l'`boot_id` actual en cada arrencada, obtenint automàticament aquestes adreces base; les adreces d'arrencades anteriors no es poden utilitzar.Després de la primera execució reeixida en la sessió d'arrencada actual, aquestes adreces s'emmagatzemen en una memòria cau a `/proc/sys/kernel/random/boot_id` i es reutilitzen per a les ordres posteriors; si el `boot_id` canvia després d'un reinici, les adreces es tornen a filtrar automàticament.
- Els desplaçaments relatius dins del TA (GOT a `0x47188` per a `qsee_is_sw_fuse_blown`, gadget ret0 a `0x1c7c`, i les entrades de la taula de comandaments `0x202 -> image+0x177d8` / `0x203 -> image+0x17adc`) són constants específiques d'aquesta compilació del microprogramari.L'eina verifica el número de compilació, els bytes del gadget ret0 i els dos punts d'apuntador de gestor de la taula de comandaments; si hi ha una discrepància, s'nega l'execució.
- Per a cada operació, la ranura GOT per a `qsee_is_sw_fuse_blown` s'estableix temporalment perquè apunti a `mov w0,wzr; ret`, la qual cosa garanteix que la comprovació del fusible de programari (SW fuse) superi la prova quan la versió 8.0.0 s'arrenca normalment; després de K R/K W, primer es restaura aquesta GOT, seguida dels camps de gestor ROP/GOT.
- **Després d'un reinici**: L'estat escrit per KMTB es troba a l'RPMB i es conserva de manera persistent; no obstant això, l'arrel temporal a DirtyFrag no és persistent, de manera que cal tornar a obtenir l'arrel abans d'executar aquesta eina. L'eina filtrarà i emmagatzemarà automàticament la direcció base del TA que s'estigui executant; no cal modificar manualment la direcció.

## Àmbit verificat i limitacions importants

- Verificat en dispositius físics:
  - Després d'un reinici, l'adreça base del TA actual es filtra automàticament sota el nou `boot_id`, i el KMTB es llegeix correctament mitjançant `0x202`;
  - Les cridades posteriors dins del mateix cicle d'arrencada accedeixen a la memòria cau del `boot_id`;
  - L'execució de `restore` (escriptura al camí mitjançant 0x203) amb un KMTB amb bytes idèntics a l'actual resulta en una consistència byte a byte en llegir-lo després de l'escriptura;
  - S'ha verificat que totes les modificacions temporals de GOT/ROP es restablixin, i el dispositiu continua funcionant normalment amb Keymaster.
- L'estat intermedi que segueix un reinici a l'arrencador original —on només s'ha escrit el KMTB i no s'ha instal·lat la cadena d'arrencada amb la clau de prova Q-HEN— encara no s'ha provat; per entrar de manera fiable a l'entorn Q-HEN, la cadena d'arrencada s'ha de tornar a signar amb la clau de prova Q-HEN Direct.
- En realitzar un `restore` a un KMTB bloquejat, si ja s'ha escrit una cadena d'arrencada signada amb una clau de prova Q-HEN, l'arrencada següent fallarà a l'AVB; assegureu-vos que la cadena d'arrencada coincideixi amb l'estat desitjat abans de la restauració.
- La eina només opera sobre el KMTB; no esborra les `metadades`/`dades d'usuari`, ni modifica el GPT, l'`init_boot`, la `recovery` o el `vbmeta`.

## Recompilar els binaris del dispositiu

```powershell
$ndk = '<ANDROID_NDK_HOME>'
$clang = "$ndk\toolchains\llvm\prebuilt\<HOST_TAG>\bin\aarch64-linux-android21-clang.cmd"
& $clang -O2 -fPIE -pie -Wall -Wextra -o .\qhen_kmtb .\qhen_kmtb.c -ldl
```

