# Du rejeu au trafic réel : Zeek + modèle + Wazuh

But : alimenter le modèle avec de vrais flux produits par Zeek à partir d'une capture
réseau, au lieu de rejouer le jeu IoT-23.

**État de la validation** : `scripts/live_zeek.py` a été testé sur un `conn.log` JSON simulé
(400 flux : 227 alertes, identique au calcul direct). Il n'a pas encore été testé sur la
vraie sortie de Zeek. Ce guide sert à faire ce test.

Prérequis : la démo installée, Docker, Wazuh en Docker en marche (voir `GUIDE_WAZUH_DOCKER.md`).
Chaque commande se tape seule, sans commentaire. Dossier de travail des captures et journaux :

```bash
mkdir -p /root/zeek-logs
```
```bash
chmod 777 /root/zeek-logs
```

## A. Tester sans trafic en direct (recommandé d'abord)

1. Repère le nom de ton interface réseau (par exemple `eth0` ou `wlan0`) :

```bash
ip -br a
```

2. Capture 30 secondes de trafic pendant que tu navigues sur quelques sites normaux, puis arrête
   avec Ctrl+C (remplace `eth0` si besoin) :

```bash
tcpdump -i eth0 -w /root/zeek-logs/normal.pcap
```

3. Fais analyser la capture par Zeek, avec une sortie JSON (image Docker officielle supposée :
   `zeek/zeek`, à confirmer avec `docker pull zeek/zeek`) :

```bash
docker run --rm -v /root/zeek-logs:/data -w /data zeek/zeek zeek -C -r normal.pcap LogAscii::use_json=T
```

4. Vérifie que `conn.log` existe, en JSON :

```bash
head -2 /root/zeek-logs/conn.log
```

Tu dois voir des lignes qui commencent par `{"ts":`. Si tu vois des lignes avec `#separator`,
Zeek est en TSV : relance l'étape 3.

5. Score les flux avec le modèle (dossier de la démo, environnement virtuel actif) :

```bash
python scripts/live_zeek.py --input /root/zeek-logs/conn.log --output /tmp/zeek_alerts.json --from-start --idle-exit 5
```

6. Compare le nombre de flux et le nombre d'alertes :

```bash
wc -l /root/zeek-logs/conn.log /tmp/zeek_alerts.json
```

**Lecture du résultat** : cette capture ne contient que du trafic normal, donc chaque alerte est
un faux positif. Le rapport `alertes / flux` est ton taux de faux positifs mesuré sur ta machine.
Le modèle a été entraîné sur des botnets IoT : s'attendre à des faux positifs élevés sur du
trafic de navigation est normal (voir `results/RESULTS.md`).

## B. Envoyer ces alertes à Wazuh

Les alertes du fichier `/tmp/zeek_alerts.json` partent vers le manager comme au guide Docker :

```bash
cat /tmp/zeek_alerts.json | docker exec -i single-node-wazuh.manager-1 sh -c 'cat >> /var/log/ids-demo/alerts.json'
```

Puis, dans Wazuh : Threat Hunting, onglet Events, recherche `rule.groups: ids_demo`.

## C. En direct

Terminal 1 : Zeek sur l'interface (il tourne sans fin, arrêt avec Ctrl+C) :

```bash
docker run --rm --network host --cap-add=NET_RAW --cap-add=NET_ADMIN -v /root/zeek-logs:/data -w /data zeek/zeek zeek -C -i eth0 LogAscii::use_json=T
```

Terminal 2 : le scoring en continu (dossier de la démo, environnement actif) :

```bash
python scripts/live_zeek.py --input /root/zeek-logs/conn.log --output /tmp/zlive.json
```

Terminal 3 : le transfert vers le manager :

```bash
tail -n 0 -F /tmp/zlive.json | docker exec -i single-node-wazuh.manager-1 sh -c 'cat >> /var/log/ids-demo/alerts.json'
```

Une ligne n'apparaît dans `conn.log` qu'à la fin de la connexion (ou à son expiration), donc
l'alerte arrive avec un retard de quelques secondes à plusieurs minutes : c'est une propriété de
Zeek, pas du modèle.

## D. Mesurer sur une attaque connue (labo isolé uniquement)

À faire **seulement contre tes propres machines virtuelles**, sur un réseau isolé, jamais contre
un réseau d'école ou d'entreprise sans autorisation écrite. Capture une attaque, analyse-la avec
Zeek (étapes A.2 à A.5) en changeant le nom du fichier `.pcap` et du dossier de sortie, puis compare
`wc -l` du `conn.log` et du fichier d'alertes. Exemple de scan de ports contre ta machine virtuelle
(remplace l'adresse) :

```bash
nmap -sS -p 1-1000 192.168.56.101
```

Le taux d'alertes sur cette capture est un rappel mesuré. Il peut être faible : le modèle n'a vu
que des botnets IoT. Note le chiffre tel quel, bon ou mauvais.

## Problèmes courants

| Symptôme | Cause et solution |
|---|---|
| `conn.log` n'est pas créé | Le dossier n'est pas accessible en écriture : `chmod 777 /root/zeek-logs`, puis relance Zeek. |
| Des lignes `#separator` dans `conn.log` | Zeek est en TSV : ajoute `LogAscii::use_json=T` à la commande Zeek. |
| `Unable to find image 'zeek/zeek'` | Le nom de l'image est à confirmer ; dis-le-moi, on en choisira une autre. |
| Le script reste sans rien afficher | Normal en direct tant qu'aucune connexion ne se termine ; fais un `ping` ou ouvre un site. |
| `Le conn.log est au format TSV` | Même cause que `#separator`. |
