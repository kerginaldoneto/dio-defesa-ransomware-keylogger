# Detecção de ransomware e keylogger com Python

Projeto para a DIO sobre sinais de criptografia para impacto e captura indevida de teclado. A modalidade escolhida foi **estudo documentado com prática defensiva local**. O exercício usa eventos sintéticos para reproduzir o que uma equipe de segurança poderia observar nos registros de endpoint e rede. O script lê um CSV local e imprime os resultados. Os nomes de hosts, processos, arquivos e destinos são fictícios.

## Cenários

| Cenário | O que a ameaça faz | O que o exercício verifica |
| --- | --- | --- |
| Ransomware | Pode tornar arquivos indisponíveis ao criptografá-los e deixar um aviso de extorsão. A chave de recuperação ou uma cópia íntegra pode permitir a recuperação, dependendo do incidente. | Um mesmo processo modifica pelo menos três documentos distintos e cria um arquivo fictício de aviso no mesmo minuto. |
| Keylogger | Pode interceptar o que a pessoa digita, guardar o conteúdo e tentar transmiti-lo. O envio é uma etapa separada da captura. | Um mesmo processo apresenta um evento fictício de acesso a entrada de teclado, grava um arquivo e tenta uma conexão externa que foi bloqueada. |

Os sinais modelam [criptografia para impacto, ATT&CK T1486](https://attack.mitre.org/techniques/T1486/) e [captura de teclado, ATT&CK T1056.001](https://attack.mitre.org/techniques/T1056/001/). Neste exercício a criptografia, o aviso, a captura e a conexão são representados por linhas do CSV.

## Como executar

Use Python 3.9 ou mais recente. Na raiz do repositório, execute:

```bash
python3 scripts/analisar_eventos.py dados/eventos_sinteticos.csv
```

No Windows, o mesmo comando pode ser executado com `py -3` no lugar de `python3`. A análise usa a biblioteca padrão e roda offline. A [saída registrada](evidencias/saida_analise.txt) permite conferir o resultado.

O CSV tem uma linha por evento. As colunas são `instante_utc`, `host`, `processo_id`, `processo`, `evento` e `objeto`. O identificador do processo é fictício. A análise correlaciona os registros por host, processo e bloco de um minuto em UTC. Em um ambiente real, usaria um identificador de instância de processo do EDR ou PID combinado com horário de início.

## Resultados

| Amostra | Resultado da análise | Interpretação |
| --- | --- | --- |
| Três documentos distintos alterados e um aviso fictício criado por `processo-a` | 1 alerta de ransomware | Combinação que justificaria conferir os arquivos e a árvore do processo. O CSV registra alterações de arquivos, sem aferir conteúdo criptografado. |
| Acesso a entrada de teclado, gravação local e tentativa de saída bloqueada para `processo-b` | 1 alerta de keylogger | Combinação que justificaria investigar o processo. O bloqueio mostra o desfecho daquela conexão fictícia. |
| Três documentos alterados por um editor conhecido | 0 alertas | O volume de alterações, isolado, ficou abaixo dos requisitos da regra. |
| Acesso a entrada de teclado por aplicativo de acessibilidade e demais ações por outro processo | 0 alertas | A regra exige que os sinais apareçam na mesma instância de processo. |

A análise processou **13 eventos e emitiu 2 alertas**. As amostras de comparação ilustram situações que poderiam gerar alertas indevidos se os sinais fossem avaliados isoladamente. O limiar de três documentos e a janela de um minuto são escolhas didáticas. Um caso real pode atravessar o limite de uma janela ou distribuir a atividade entre processos. As regras dependem de telemetria disponível e servem como ponto de partida para investigação.

## Prevenção, detecção e resposta

| Controle | Aplicação prática |
| --- | --- |
| Antivírus e EDR | Manter proteção atualizada e correlacionar atividade de arquivos e processos. Investigar o executável, o processo pai e a conta associada antes de classificar um alerta. |
| Firewall e segmentação | Restringir a comunicação entre redes de usuários, servidores e backup. Registrar conexões de saída e limitar tráfego direto de estações conforme a política da organização. |
| Sandboxing | Analisar anexos e executáveis suspeitos em um ambiente separado da produção, com controle de rede e sem acesso a dados corporativos. |
| Conscientização e menor privilégio | Treinar a equipe para verificar anexos, instaladores e pedidos de credenciais. Limitar permissões de usuários e contas de serviço. |
| Backup e recuperação | Manter cópias isoladas e testar periodicamente a restauração. Validar a recuperação de arquivos e o funcionamento da aplicação em ambiente separado. |

Em uma suspeita de ransomware, a resposta começa pela contenção do equipamento ou segmento afetado, preservação de evidências e verificação da extensão do incidente antes de restaurar uma cópia íntegra. Em uma suspeita de keylogger, investigar a origem, revogar sessões e trocar as credenciais possivelmente afetadas a partir de um equipamento confiável. Um backup ajuda a recuperar disponibilidade. A exposição de credenciais exige resposta própria. Consulte o [guia de resposta e prevenção da CISA](https://www.cisa.gov/sites/default/files/2025-03/StopRansomware-Guide%20508.pdf).

## Arquivos

- [Script de análise](scripts/analisar_eventos.py)
- [Eventos sintéticos](dados/eventos_sinteticos.csv)
- [Saída da execução](evidencias/saida_analise.txt)
