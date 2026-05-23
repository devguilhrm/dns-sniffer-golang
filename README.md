# DNS Sniffer

Projeto demonstrativo de um sniffer DNS passivo escrito em Go. A ferramenta captura trafego DNS em tempo real, interpreta consultas e respostas e exibe informacoes uteis para analise de rede, troubleshooting e estudo de protocolos.

> Use somente em redes proprias, laboratorios ou ambientes onde voce tem autorizacao explicita.

## O que o projeto faz

O `dns-sniffer` monitora pacotes DNS que passam por uma interface de rede e mostra, no terminal, quais dominios estao sendo consultados, quais servidores estao respondendo, o tipo do registro DNS e metadados do pacote.

Ele foi construido como projeto de demonstracao para explorar:

- captura de pacotes em baixo nivel;
- parsing manual de protocolos de rede;
- diferencas entre captura no Linux e no Windows;
- filtros de rede para reduzir ruido;
- logging de evidencias para analise posterior.

## Exemplo de uso

```text
[*] sniffer ativo em Wi-Fi 3...
[15:02:11] 192.168.1.10:54231 -> 8.8.8.8:53 UDP Q id=0x31ab  ->  example.com A/IN
[15:02:11] 8.8.8.8:53 -> 192.168.1.10:54231 UDP R id=0x31ab  ->  example.com A/IN NOERROR
  AN example.com A IN ttl=300 93.184.216.34
```

Ao encerrar com `Ctrl+C`, a ferramenta mostra um resumo:

```text
[*] encerrado.
[*] pacotes DNS: 42
[*] dominios unicos: 18
```

## Tecnologias e conceitos

- **Go**: linguagem principal do projeto, usada pela performance, simplicidade de distribuicao e acesso a APIs de sistema.
- **Raw sockets no Linux**: captura direta com `AF_PACKET`, permitindo leitura de frames Ethernet.
- **Npcap no Windows**: captura de pacotes via driver Npcap.
- **gopacket/pcap**: integracao com libpcap/Npcap no Windows.
- **BPF filter**: filtro `ip and (udp port 53 or tcp port 53)` para capturar somente trafego DNS relevante no Windows.
- **DNS parser proprio**: decodificacao manual de cabecalho DNS, perguntas, respostas, authorities e additionals.
- **IPv4, UDP e TCP**: suporte a DNS sobre UDP e DNS sobre TCP com prefixo de tamanho de 2 bytes.
- **ANSI colors**: saida colorida no terminal, com opcao para desabilitar.

## Pipeline de captura

```text
Frame Ethernet
  -> valida IPv4
  -> identifica UDP/TCP
  -> filtra porta 53
  -> extrai payload DNS
  -> parseia mensagem DNS
  -> imprime consulta/resposta
  -> opcionalmente salva log
```

## Recursos

- Lista interfaces disponiveis.
- Captura DNS em tempo real.
- Filtra por IP de origem.
- Exibe consultas e respostas DNS.
- Identifica direcao da mensagem: query (`Q`) ou response (`R`).
- Mostra `rcode`, como `NOERROR`, `NXDOMAIN`, `SERVFAIL` e outros.
- Modo verbose com tamanho do frame, MAC de origem e secoes DNS.
- Exporta logs para arquivo.
- Conta total de pacotes DNS e dominios unicos ao finalizar.

## Tipos DNS decodificados

O parser exibe nomes amigaveis e RDATA decodificado para registros comuns:

- `A`
- `AAAA`
- `CNAME`
- `NS`
- `PTR`
- `MX`
- `TXT`
- `SOA`
- `SRV`
- `OPT`
- `HTTPS`

Quando o tipo nao possui decoder especifico, o RDATA e exibido em hexadecimal.

## Arquitetura do projeto

```text
dns-sniffer/
|-- cmd/
|   `-- dns_scan/
|       `-- main.go       # ponto de entrada do binario
|
|-- internal/
|   `-- sniffer/
|       |-- linux.go            # runner Linux com raw socket AF_PACKET
|       |-- windows.go          # runner Windows com Npcap/gopacket
|       |-- unsupported.go      # fallback para sistemas nao suportados
|       |-- packet.go           # valida Ethernet/IPv4, identifica UDP/TCP e extrai payload DNS
|       |-- dns_parser.go       # parser DNS e decodificacao de registros
|       |-- common.go           # flags, interfaces, impressao e estatisticas
|       `-- utils.go            # cores ANSI, horario, IPv4 e escrita de logs
|
|-- Makefile
|-- .gitignore
|-- go.mod
|-- go.sum
`-- README.md
```

Fluxo interno:

```text
cmd/dns_scan/main.go
  -> internal/sniffer/linux.go ou windows.go
  -> captura pacote bruto da interface
  -> packet.go filtra IPv4 + UDP/TCP porta 53
  -> dns_parser.go interpreta a mensagem DNS
  -> common.go formata a saida e atualiza estatisticas
  -> utils.go aplica cores, horario e persistencia em log
```

## Como compilar

```bash
go build -o dns_scan ./cmd/dns_scan
```

Se estiver em um ambiente com `make` disponivel:

```bash
make
```

## Como rodar no Linux

Raw sockets exigem permissao de root ou capability `CAP_NET_RAW`.

```bash
sudo ./dns_scan -list-interfaces
sudo ./dns_scan -i eth0
sudo ./dns_scan -i eth0 -t 192.168.1.42 -v -o capture.log
```

## Como rodar no Windows

Pre-requisitos:

- Instalar o **Npcap**.
- Marcar a opcao de compatibilidade com a WinPcap API, se necessario.
- Abrir PowerShell ou CMD como Administrador.

Comandos:

```powershell
go run ./cmd/dns_scan -list-interfaces
go run ./cmd/dns_scan -i "Wi-Fi 3"
go run ./cmd/dns_scan -i "Wi-Fi 3" -t 192.168.1.42 -v -o capture.log
```

Tambem e possivel informar diretamente o device Npcap em `-i`, por exemplo:

```powershell
go run ./cmd/dns_scan -i "\\Device\\NPF_{GUID}"
```

## Flags

```text
-i <interface>       interface de captura
-list-interfaces     lista interfaces e sai
-t <ip>              filtra por IP de origem
-v                   habilita modo verbose
-o <arquivo>         salva a saida em arquivo de log
-color=false         desabilita cores ANSI
```

## Observacoes tecnicas

- A captura e passiva: o programa nao envia pacotes na rede.
- O foco e trafego DNS tradicional na porta 53.
- DNS sobre HTTPS (`DoH`) e DNS sobre TLS (`DoT`) nao sao decodificados, pois trafegam criptografados ou em outras portas.
- No Linux, a captura parte de frames Ethernet lidos via raw socket.
- No Windows, a captura depende do Npcap e usa `gopacket` para acessar os pacotes.
- Em alguns adapters Windows, o MAC de origem pode nao estar disponivel; nesse caso o verbose mostra `mac=n/a`.

## Objetivo educacional

Este projeto demonstra como uma ferramenta de observabilidade de rede pode ser construida do zero, passando por captura, filtragem, parsing binario e apresentacao dos dados. Ele tambem reforca boas praticas de seguranca: sniffers devem ser usados apenas com autorizacao e para fins legitimos de aprendizado, diagnostico ou auditoria.
