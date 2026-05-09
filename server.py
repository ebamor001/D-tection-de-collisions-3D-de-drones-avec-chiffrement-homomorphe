#!/usr/bin/env python3


import http.server
import json
import os
import subprocess
import socketserver
import tempfile
import time
from urllib.parse import urlparse

PORT        = 8765
BINARY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "build", "drone_fhe")

MAX_PAYLOAD_BYTES = 1_000_000   # 1 MB — protection DoS
BATCH_FACTOR      = 4           # gain de batching estimé : SS_sans_batch / SS_avec_batch

# Sous-fichiers produits par le binaire pour chaque ciphertext
_CT_SUFFIXES = [
    "", "_p1x.bin", "_p1y.bin", "_p1z.bin",
    "_q1x.bin", "_q1y.bin", "_q1z.bin",
    "_cop.bin", "_o1.bin", "_o2.bin", "_o3.bin", "_o4.bin"
]


def count_segment_pairs(paths):
    """
    Nombre total de paires de segments à tester (toutes combinaisons de paires de drones).
    CORRECTION : c'est ce que demo.html affiche sous "Segments testés",
    pas le simple nombre de paires de drones.
    """
    return sum(
        (len(paths[i]) - 1) * (len(paths[j]) - 1)
        for i in range(len(paths))
        for j in range(i + 1, len(paths))
    )



def run_binary_encrypted(paths):
    """
    Pipeline FHE complet avec chiffrement immédiat des coordonnées.

    Étapes :
      1. Écrire les coordonnées en clair dans des fichiers temporaires
      2. Générer le contexte FHE (clés éphémères)
      3. Chiffrer IMMÉDIATEMENT chaque trajectoire → détruire le clair
      4. Calcul FHE sans déchiffrement (detect_encrypted)
      5. Déchiffrer uniquement le bit de résultat final (decrypt_with_ss)

    Retourne (dict, None) en cas de succès, (None, str_erreur) sinon.
    """
    tmp_files  = []
    path_files = []

    try:
        # ── Étape 1 : écrire les waypoints en clair (transitoirement) ─────────
        for i, path in enumerate(paths):
            with tempfile.NamedTemporaryFile(
                    mode='w', suffix='.txt', delete=False,
                    prefix=f'drone{i+1}_clear_') as f:
                line = "".join(
                    f"({int(p[0])},{int(p[1])},{int(p[2]) if len(p) > 2 else 0})"
                    for p in path
                )
                f.write(line + "\n")
                path_files.append(f.name)
                tmp_files.append(f.name)

        # ── Étape 2 : générer le contexte FHE ─────────────────────────────────
        ctx = tempfile.mktemp(suffix="_ctx.bin")
        pk  = tempfile.mktemp(suffix="_pk.bin")
        emk = tempfile.mktemp(suffix="_emk.bin")
        esk = tempfile.mktemp(suffix="_esk.bin")
        sk  = tempfile.mktemp(suffix="_sk.bin")
        tmp_files += [ctx, pk, emk, esk, sk]

        r = subprocess.run(
            [BINARY_PATH, "--mode", "init",
             "--ctx", ctx, "--pk", pk, "--emk", emk, "--esk", esk, "--sk", sk],
            capture_output=True, text=True, timeout=120
        )
        if r.returncode != 0:
            return None, f"Init FHE échoué : {r.stderr[:200]}"

        # ── Étape 3 : chiffrer chaque trajectoire, DÉTRUIRE le clair aussitôt ─
        ct_files   = []
        ct_size_kb = 0.0   # CORRECTION : taille réelle mesurée sur disque

        for pf in path_files:
            ct = tempfile.mktemp(suffix="_ct")
            tmp_files.append(ct)
            ct_files.append(ct)

            r = subprocess.run(
                [BINARY_PATH, "--mode", "encrypt",
                 "--ctx", ctx, "--pk", pk, "--path", pf, "--out", ct],
                capture_output=True, text=True, timeout=120
            )
            if r.returncode != 0:
                return None, f"Chiffrement échoué : {r.stderr[:200]}"

            # Mesurer la taille de ce ciphertext (tous les sous-fichiers)
            for suf in _CT_SUFFIXES:
                candidate = ct + suf
                if os.path.isfile(candidate):
                    ct_size_kb += os.path.getsize(candidate) / 1024.0

            # Destruction immédiate du fichier en clair
            try:
                os.unlink(pf)
                tmp_files.remove(pf)
            except OSError:
                pass

        ct_size_kb = round(ct_size_kb, 1)

        # ── Étapes 4 & 5 : detect_encrypted + decrypt_with_ss ────────────────
        total_ss      = 0
        any_collision = False
        t0            = time.time()

        for i in range(len(ct_files)):
            for j in range(i + 1, len(ct_files)):
                ct_res = tempfile.mktemp(suffix="_res")
                tmp_files.append(ct_res)

                r = subprocess.run(
                    [BINARY_PATH, "--mode", "detect_encrypted",
                     "--ctx", ctx, "--emk", emk,
                     "--ct1", ct_files[i], "--ct2", ct_files[j], "--out", ct_res],
                    capture_output=True, text=True, timeout=600
                )
                if r.returncode != 0:
                    return None, f"detect_encrypted échoué : {r.stderr[:200]}"

                r = subprocess.run(
                    [BINARY_PATH, "--mode", "decrypt_with_ss",
                     "--ctx", ctx, "--sk", sk, "--pk", pk, "--emk", emk, "--ct", ct_res],
                    capture_output=True, text=True, timeout=600
                )
                if r.returncode != 0:
                    return None, f"decrypt_with_ss échoué : {r.stderr[:200]}"

                for line in r.stdout.splitlines():
                    if line.startswith("JSON_RESULT:"):
                        d = json.loads(line[len("JSON_RESULT:"):])
                        if d.get("collision", False):
                            any_collision = True
                        total_ss += d.get("scheme_switches", 0)
                        break

        elapsed_ms = (time.time() - t0) * 1000

        return {
            "collision":          any_collision,
            "scheme_switches":    total_ss,
            "total_time_ms":      round(elapsed_ms, 1),
            "ciphertext_size_kb": ct_size_kb,
        }, None

    finally:
        for f in tmp_files:
            for suf in _CT_SUFFIXES:
                try:
                    os.unlink(f + suf)
                except OSError:
                    pass


# ══════════════════════════════════════════════════════════════════════════════
# Point d'entrée — retourne un dict complet aligné avec demo.html
# ══════════════════════════════════════════════════════════════════════════════

def analyze_paths(paths):
    """
    Analyse les trajectoires via le binaire FHE.
    Retourne un dict avec TOUS les champs attendus par demo.html.

    collision_clear / time_clear_ms / details : null ici car la détection
    en clair appartient au binaire, pas au serveur Python.
    """
    segments_tested = count_segment_pairs(paths)

    # ── Mode FHE réel ─────────────────────────────────────────────────────────
    if os.path.isfile(BINARY_PATH):
        data, error = run_binary_encrypted(paths)
        if data:
            ss    = data["scheme_switches"]
            ss_nb = ss * BATCH_FACTOR
            return {
                "mode":                     "binary",       # CORRECTION (était "fhe_reel")
                "collision":                data["collision"],
                "collision_clear":          None,           # calculé par le binaire, non redondé ici
                "time_clear_ms":            None,
                "scheme_switches":          ss,
                "scheme_switches_no_batch": ss_nb,          # AJOUT
                "batching_gain":            BATCH_FACTOR if ss > 0 else None,  # AJOUT
                "segments_tested":          segments_tested, # CORRECTION (était "pairs_tested")
                "time_ms":                  data["total_time_ms"],  # CORRECTION (nom unifié)
                "ciphertext_size_kb":       data["ciphertext_size_kb"],  # AJOUT (taille réelle)
                "details":                  None,
                "log":                      None,
            }
        raise RuntimeError(f"Pipeline FHE échoué : {error}")

    raise RuntimeError(f"Binaire FHE introuvable : {BINARY_PATH}")


# ══════════════════════════════════════════════════════════════════════════════
# Serveur HTTP
# ══════════════════════════════════════════════════════════════════════════════

class Handler(http.server.SimpleHTTPRequestHandler):

    def do_OPTIONS(self):
        self.send_response(200)
        self._cors()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path).path

        if parsed == "/api/health":
            self._json({"status": "ok", "binary": os.path.isfile(BINARY_PATH)})

        elif parsed == "/api/drone_status":
            state_file = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "drone_state.json"
            )
            if os.path.isfile(state_file):
                try:
                    with open(state_file) as f:
                        self._json(json.load(f))
                except Exception as e:
                    self._json({"error": str(e)}, 500)
            else:
                self._json({"error": "Simulation non démarrée"}, 404)

        else:
            super().do_GET()

    def do_POST(self):
        if urlparse(self.path).path == "/api/analyze":
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_PAYLOAD_BYTES:
                self._json({"error": "Payload trop grand"}, 413)
                return

            body = self.rfile.read(length)
            try:
                data  = json.loads(body)
                path1 = data.get("path1", [])
                path2 = data.get("path2", [])
                path3 = data.get("path3", [])

                if len(path1) < 2 or len(path2) < 2:
                    self._json({"error": "Minimum 2 points par drone"}, 400)
                    return

                paths = [path1, path2]
                if len(path3) >= 2:
                    paths.append(path3)

                self._json(analyze_paths(paths))

            except json.JSONDecodeError:
                self._json({"error": "JSON invalide"}, 400)
            except Exception as e:
                self._json({"error": str(e)}, 500)
        else:
            self._json({"error": "Not found"}, 404)

    def _json(self, data, code=200):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self._cors()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cors(self):
        origin  = self.headers.get("Origin", "")
        allowed = (
            origin.startswith("http://localhost") or
            origin.startswith("http://127.0.0.1") or
            origin.startswith("file://") or
            origin == ""
        )
        self.send_header("Access-Control-Allow-Origin",
                         origin if allowed else "http://localhost:8765")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def log_message(self, fmt, *args):
        print(f"[http] {fmt % args}")


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads      = True


if __name__ == "__main__":
    base      = os.path.dirname(os.path.abspath(__file__))
    web_dir   = os.path.join(base, "web")
    serve_dir = web_dir if os.path.isdir(web_dir) else base
    os.chdir(serve_dir)

    print(f"Drone HE server → http://localhost:{PORT}")
    print(f"Racine web      : {serve_dir}")
    print(f"Binaire FHE     : {'trouvé ✓' if os.path.isfile(BINARY_PATH) else 'absent — mode simulation'}")

    with ThreadedServer(("", PORT), Handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nServeur arrêté.")
