"""Correlaciona eventos sintéticos de endpoint e rede de um CSV local."""

import argparse
import csv
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

CAMPOS = {"instante_utc", "host", "processo_id", "processo", "evento", "objeto"}
LIMIAR_DOCUMENTOS = 3
SINAIS_KEYLOGGER = {"entrada_teclado", "gravacao_log", "saida_bloqueada"}


def carregar_eventos(caminho):
    grupos = defaultdict(lambda: defaultdict(set))
    total = 0

    with caminho.open(encoding="utf-8", newline="") as arquivo:
        leitor = csv.DictReader(arquivo)
        if not CAMPOS.issubset(leitor.fieldnames or ()):
            raise ValueError("Cabeçalhos obrigatórios ausentes: " + ", ".join(sorted(CAMPOS)))

        for linha in leitor:
            valores = {campo: (linha[campo] or "").strip() for campo in CAMPOS}
            if not all(valores.values()):
                raise ValueError(f"Campo obrigatório vazio na linha {leitor.line_num}.")
            try:
                instante = datetime.fromisoformat(valores["instante_utc"].replace("Z", "+00:00"))
            except ValueError as erro:
                raise ValueError(f"Instante inválido na linha {leitor.line_num}.") from erro
            if instante.utcoffset() != timedelta(0):
                raise ValueError(f"Informe um instante em UTC na linha {leitor.line_num}.")

            minuto = instante.astimezone(timezone.utc).replace(second=0, microsecond=0)
            chave = (minuto, valores["host"], valores["processo_id"], valores["processo"])
            grupos[chave][valores["evento"]].add(valores["objeto"])
            total += 1
    return total, grupos


def gerar_alertas(grupos):
    for (minuto, host, processo_id, processo), eventos in sorted(grupos.items()):
        contexto = f"{minuto:%Y-%m-%d %H:%M} UTC | {host} | {processo} ({processo_id})"
        documentos = len(eventos.get("alteracao_documento", ()))
        if documentos >= LIMIAR_DOCUMENTOS and "aviso_ficticio" in eventos:
            yield f"{contexto} | Ransomware: {documentos} documentos distintos e aviso fictício."
        if SINAIS_KEYLOGGER.issubset(eventos):
            yield f"{contexto} | Keylogger: acesso a entrada, gravação local e saída bloqueada."


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path, help="CSV local com os eventos")
    argumentos = parser.parse_args()
    try:
        total, grupos = carregar_eventos(argumentos.csv)
    except (OSError, ValueError, csv.Error) as erro:
        parser.exit(2, f"Erro ao ler os eventos: {erro}\n")

    alertas = list(gerar_alertas(grupos))
    print(f"Eventos analisados: {total}")
    for alerta in alertas:
        print(alerta)
    print(f"Alertas emitidos: {len(alertas)}")


if __name__ == "__main__":
    main()
