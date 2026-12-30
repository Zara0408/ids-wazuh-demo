# Brancher la démo sur Wazuh (Docker)

Procédure testée sur Kali Linux avec Wazuh 4.14 en Docker (déploiement « single-node » :
un manager, un indexeur, un tableau de bord). Elle évite l'installateur classique de Wazuh,
qui ne gère pas Kali et échoue si les paquets du système sont abîmés.

Prérequis : Docker et Docker Compose installés, 6 Go de mémoire disponibles, la démo déjà
installée (voir `GUIDE_KALI.md`), en root ou avec `sudo`. Chaque commande se tape seule, sans commentaire.

## 1. Démarrer Wazuh

Wazuh exige que le noyau autorise au moins 262144 zones mémoire mappées.

```bash
sysctl -w vm.max_map_count=262144
```
```bash
echo "vm.max_map_count=262144" >> /etc/sysctl.conf
```
```bash
cd /root
```
```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.0 --depth 1
```

Si `v4.14.0` n'existe pas, liste les versions et reprends la dernière `v4.14.x` :

```bash
git ls-remote --tags https://github.com/wazuh/wazuh-docker.git | tail -5
```
```bash
cd wazuh-docker/single-node
```
```bash
docker compose -f generate-indexer-certs.yml run --rm generator
```
```bash
docker compose up -d
```

Attends environ deux minutes, puis vérifie :

```bash
docker compose ps
```

Les trois conteneurs (manager, indexer, dashboard) doivent être `running`.

## 2. Se connecter

Ouvre `https://localhost` dans le navigateur (ignore l'avertissement de certificat).
Les identifiants sont dans le fichier de configuration :

```bash
grep -n "INDEXER_USERNAME\|INDEXER_PASSWORD" docker-compose.yml
```

Il n'y a aucun agent enregistré : c'est normal, la démo n'en a pas besoin.

## 3. Installer les règles dans le manager

Le nom du service doit être `wazuh.manager` :

```bash
docker compose ps --services
```
```bash
docker compose cp /chemin/vers/ids-wazuh-demo/wazuh/ids_demo_rules.xml wazuh.manager:/var/ossec/etc/rules/ids_demo_rules.xml
```
```bash
docker compose exec wazuh.manager chown wazuh:wazuh /var/ossec/etc/rules/ids_demo_rules.xml
```
```bash
docker compose exec wazuh.manager chmod 660 /var/ossec/etc/rules/ids_demo_rules.xml
```

Remplace `/chemin/vers/ids-wazuh-demo` par le dossier où tu as installé la démo.

## 4. Créer le fichier d'alertes et le déclarer

```bash
docker compose exec wazuh.manager mkdir -p /var/log/ids-demo
```
```bash
docker compose exec wazuh.manager touch /var/log/ids-demo/alerts.json
```
```bash
docker compose exec wazuh.manager chmod 666 /var/log/ids-demo/alerts.json
```

Cette commande ajoute le bloc `localfile` à la fin de `ossec.conf` ; elle tient sur une seule ligne :

```bash
docker compose exec -T wazuh.manager sh -c 'printf "<ossec_config>\n  <localfile>\n    <log_format>json</log_format>\n    <location>/var/log/ids-demo/alerts.json</location>\n  </localfile>\n</ossec_config>\n" >> /var/ossec/etc/ossec.conf'
```

Teste la configuration (aucune sortie = valide), puis redémarre le conteneur :

```bash
docker compose exec wazuh.manager /var/ossec/bin/wazuh-analysisd -t
```
```bash
docker compose restart wazuh.manager
```

## 5. Tester une alerte

Depuis le dossier de la démo, avec l'environnement virtuel activé :

```bash
python scripts/replay.py --output /tmp/a.json --limit 300 --rate 0
```

Puis, depuis `wazuh-docker/single-node` :

```bash
head -1 /tmp/a.json | docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest
```

Attendu : `Rule id: '100102'` (ou 100101 / 100100), `groups: ['ids_demo']`, et
`Alert to be generated`.

Envoyer toutes les alertes d'un coup :

```bash
cat /tmp/a.json | docker compose exec -T wazuh.manager sh -c 'cat >> /var/log/ids-demo/alerts.json'
```

## 6. Voir les alertes dans le tableau de bord

Menu **Threat Hunting**, onglet **Events**, recherche :

```
rule.groups: ids_demo
```

Champs utiles : `rule.id`, `data.ids.score`, `data.ids.severity`, `data.ids.src_ip`, `data.ids.dst_ip`.

Résultat obtenu lors du test : 162 alertes `ids_demo`, dont 4 de niveau 12 (règle de corrélation
100103). Le second rejeu en direct a écrit 113 alertes pour 200 flux scorés.

## 7. Démo en direct

Le script écrit un fichier sur l'hôte ; un transfert le recopie dans le conteneur au fil de l'eau.

Terminal 1 (il reste bloqué en attente, c'est normal) :

```bash
rm -f /tmp/live.json
```
```bash
tail -n 0 -F /tmp/live.json | docker exec -i single-node-wazuh.manager-1 sh -c 'cat >> /var/log/ids-demo/alerts.json'
```

Terminal 2, depuis le dossier de la démo :

```bash
python scripts/replay.py --output /tmp/live.json --limit 200 --rate 2
```

Clique sur **Refresh** dans l'onglet Events pendant l'envoi. Quand le script a fini, arrête le
terminal 1 avec Ctrl+C.

## Problèmes courants

| Symptôme | Cause et solution |
|---|---|
| L'installateur Wazuh échoue sur `apt-transport-https` | Les paquets du système sont abîmés (`apt-get -f install` échoue). Ne force rien : utilise ce guide Docker. |
| `Remote branch v4.14.0 not found` | Cherche la bonne étiquette avec `git ls-remote --tags`. |
| Le dashboard répond « not ready yet » | Attends une à deux minutes. |
| `python: can't open file scripts/replay.py` | Tu n'es pas dans le dossier de la démo : `cd` vers ce dossier d'abord. |
| `tail: cannot open ... No such file` | Normal : le fichier apparaît quand le script démarre. Ne tape pas Ctrl+C. |
| Le compteur ne bouge pas | Le transfert vers le conteneur n'a pas tourné : envoie le fichier avec la commande `cat` de l'étape 5. |

## À savoir

- `/var/log/ids-demo/alerts.json` est dans le conteneur : après `docker compose down` puis `up`,
  refais les étapes 3 et 4. Un simple `docker compose restart` conserve le fichier.
- Le fichier `wazuh-docker/single-node/config/wazuh_indexer_ssl_certs` contient les certificats :
  ne le publie pas.
- Ce test rejoue des captures IoT-23 enregistrées. Un test sur un réseau réel (école, entreprise)
  demande une autorisation écrite préalable, en mode observation uniquement.
