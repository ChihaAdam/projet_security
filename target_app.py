#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Application de test standardisée (Client / Serveur)
Mini-Projet Cybersécurité LSI3 — Faculté des Sciences de Sfax
"App-Traffic Profiler & Least-Privilege Advisor"

Calcul des ports à partir du numéro de groupe (ex: G01 -> N = 1) :
  - Port légitime (apprentissage)   : P_legit   = 8000 + N  (ex: G01 -> 8001)
  - Port d'anomalie (dérive / drift): P_anomaly = 8100 + N  (ex: G01 -> 8101)

Exemples d'utilisation (ouvrir deux terminaux) :
  Terminal 1 (Serveur) : python target_app.py --group G01 --mode server
  Terminal 2 (Normal)  : python target_app.py --group G01 --mode normal
  Terminal 2 (Dérive)  : python target_app.py --group G01 --mode drift
"""

import argparse
import re
import socket
import sys
import threading
import time
from datetime import datetime

HOST = "127.0.0.1"


def parse_group_number(group_str: str) -> int:
    """Extrait l'entier N depuis une chaîne de groupe ('G01', 'g1', '1', etc.)."""
    match = re.fullmatch(r"[Gg]?0*(\d+)", group_str.strip())
    if not match:
        raise ValueError(f"Format de groupe invalide : '{group_str}'. Exemple attendu : G01")
    num = int(match.group(1))
    if num <= 0 or num > 99:
        raise ValueError("Le numéro de groupe doit être compris entre 1 et 99 (ex: G01 à G58).")
    return num


def log(tag: str, msg: str) -> None:
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"[{ts}] [{tag}] {msg}", flush=True)


def run_tcp_listener(host: str, port: int, label: str, stop_event: threading.Event) -> None:
    """Lance un serveur TCP simple sur (host, port)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(5)
        srv.settimeout(1.0)
        log(label, f"En écoute sur {host}:{port}")

        while not stop_event.is_set():
            try:
                conn, addr = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with conn:
                try:
                    data = conn.recv(1024)
                    text = data.decode("utf-8", errors="replace").strip()
                    log(label, f"Connexion reçue de {addr[0]}:{addr[1]} | Données : {text}")
                    reply = f"ACK:{label}:{port}"
                    conn.sendall(reply.encode("utf-8"))
                except OSError as exc:
                    log(label, f"Erreur client : {exc}")


def run_server(group_label: str, p_legit: int, p_anomaly: int) -> None:
    stop_event = threading.Event()
    t1 = threading.Thread(
        target=run_tcp_listener,
        args=(HOST, p_legit, f"SERVEUR-LEGIT-{group_label}", stop_event),
        daemon=True,
    )
    t2 = threading.Thread(
        target=run_tcp_listener,
        args=(HOST, p_anomaly, f"SERVEUR-ANOMALIE-{group_label}", stop_event),
        daemon=True,
    )
    t1.start()
    t2.start()

    log("SYSTEM", f"Serveurs prêts pour {group_label}. Appuyez sur Ctrl+C pour arrêter.")
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        log("SYSTEM", "Arrêt des serveurs en cours...")
        stop_event.set()
        t1.join(timeout=2)
        t2.join(timeout=2)


def send_tcp_message(port: int, payload: str, label: str, timeout: float = 3.0) -> bool:
    """Envoie un message TCP unique vers HOST:port et affiche le résultat."""
    try:
        with socket.create_connection((HOST, port), timeout=timeout) as sock:
            local_ip, local_port = sock.getsockname()
            log(label, f"Connecté : {local_ip}:{local_port} -> {HOST}:{port}")
            sock.sendall(payload.encode("utf-8"))
            resp = sock.recv(1024).decode("utf-8", errors="replace")
            log(label, f"Réponse reçue : {resp}")
            return True
    except ConnectionRefusedError:
        log(label, f"ÉCHEC : Connexion refusée sur {HOST}:{port} (serveur non lancé ?)")
        return False
    except (socket.timeout, PermissionError, OSError) as exc:
        log(label, f"BLOQUÉ / TIMEOUT sur {HOST}:{port} ({exc})")
        return False


def run_normal(group_label: str, p_legit: int, count: int, interval: float) -> None:
    log("CLIENT-NORMAL", f"Début du profilage légitime ({group_label}) -> {HOST}:{p_legit}")
    for i in range(1, count + 1):
        msg = f"HELLO|{group_label}|MODE=NORMAL|REQ={i}"
        send_tcp_message(p_legit, msg, f"NORMAL {i}/{count}")
        if i < count:
            time.sleep(interval)
    log("CLIENT-NORMAL", "Fin de la séquence légitime.")


def run_drift(group_label: str, p_legit: int, p_anomaly: int, interval: float) -> None:
    log("CLIENT-DRIFT", f"Début du scénario de dérive ({group_label})")
    # 1. Trafic normal attendu
    send_tcp_message(p_legit, f"HELLO|{group_label}|MODE=DRIFT_LEGIT", "LEGIT")
    time.sleep(interval)
    # 2. Trafic inattendu (dérive / simulation d'exfiltration)
    log("CLIENT-DRIFT", f"Tentative de connexion INATTENDUE vers {HOST}:{p_anomaly} !")
    ok = send_tcp_message(p_anomaly, f"EXFIL|{group_label}|SENSITIVE_DATA", "ANOMALIE")
    if ok:
        log("CLIENT-DRIFT", "RÉSULTAT : Le trafic anormal est PASSÉ (non bloqué par le pare-feu).")
    else:
        log("CLIENT-DRIFT", "RÉSULTAT : Le trafic anormal a été BLOQUÉ ou n'a pas atteint le serveur.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Application de test LSI3 (App-Traffic Profiler & Least-Privilege Advisor)"
    )
    parser.add_argument(
        "--group", "-g", required=True, help="Numéro de groupe (ex: G01, G12, G58)"
    )
    parser.add_argument(
        "--mode",
        "-m",
        required=True,
        choices=["server", "normal", "drift"],
        help="Mode d'exécution : server | normal | drift",
    )
    parser.add_argument(
        "--count",
        "-c",
        type=int,
        default=5,
        help="Nombre de requêtes en mode normal (défaut : 5)",
    )
    parser.add_argument(
        "--interval",
        "-i",
        type=float,
        default=2.0,
        help="Pause en secondes entre deux requêtes (défaut : 2.0)",
    )

    args = parser.parse_args()
    try:
        num = parse_group_number(args.group)
    except ValueError as err:
        print(f"Erreur : {err}", file=sys.stderr)
        sys.exit(1)

    group_label = f"G{num:02d}"
    p_legit = 8000 + num
    p_anomaly = 8100 + num

    print("=" * 60)
    print(f"  Target App LSI3 — Groupe : {group_label}")
    print(f"  Port légitime   (P_legit)   : {p_legit}")
    print(f"  Port d'anomalie (P_anomaly) : {p_anomaly}")
    print("=" * 60)

    if args.mode == "server":
        run_server(group_label, p_legit, p_anomaly)
    elif args.mode == "normal":
        run_normal(group_label, p_legit, args.count, args.interval)
    elif args.mode == "drift":
        run_drift(group_label, p_legit, p_anomaly, args.interval)


if __name__ == "__main__":
    main()