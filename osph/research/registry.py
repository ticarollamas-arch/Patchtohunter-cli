"""Seed catalogue of official security programs relevant to open source.

Every entry was checked against official pages on VERIFIED_ON by the OSPH
developers. It is a starting point only: the researcher agent re-fetches the
official URLs live and reports the date of that verification. Fields not
confirmed by an official source are left as None and shown as
"não confirmado na fonte" — never filled in by guesswork.

Program types:
  BUG_BOUNTY            pays for vulnerability reports
  PATCH_REWARDS         pays for security patches / proactive hardening
  VULNERABILITY_REWARDS vendor VRP for its own OSS
  DISCLOSURE_ONLY       coordinated disclosure, no financial reward
"""
from __future__ import annotations

VERIFIED_ON = "2026-12-12"

# Tier 1 of the Google Patch Rewards scope (github.com/google/bughunters/.../scope.md), repository-style names.
PATCH_REWARDS_TIER1 = {
    "libjpeg", "libjpeg-turbo", "libpng", "giflib", "zlib", "libxml2", "protobuf", "flatbuffers", "grpc",
    "protoc-gen-validate", "libpcap", "libwebp", "libtiff", "libjxl", "jpegxl", "libvpx", "ogg", "libogg", "libavif",
    "ffmpeg", "envoy", "xds", "httpd", "lighttpd", "nginx", "sendmail", "postfix", "exim", "dovecot", "chromium",
    "blink", "openssl", "nss", "tink", "highwayhash", "tz", "icu", "re2", "elfutils", "libzip", "lz4", "tensorflow",
    "boringssl", "nsjail", "openssh", "openssh-portable", "openvpn", "bind9", "ntp", "c-ares", "wordpress",
    "wordpress-develop", "joomla-cms", "drupal", "magento2", "prestashop", "opencart", "typo3", "angular", "sdk",
    "django", "dojo", "ember.js", "gwt", "go", "jinja", "werkzeug", "flask", "jquery", "knockout", "polymer",
    "struts", "wicket", "civiform", "linux", "liburing", "libcap", "yum", "apt", "pip", "npm", "cli", "gcc",
    "binutils", "binutils-gdb", "llvm-project", "bzip2", "tar", "gzip", "cpio", "xz", "p7zip", "ncompress", "lzo",
    "zstd",
}
# repos whose short name is ambiguous: require the owning organization too
PATCH_REWARDS_ORG_ONLY = {("golang", "go"), ("npm", "cli"), ("dart-lang", "sdk"), ("torvalds", "linux"),
                          ("google", "tink"), ("google", "re2"), ("unicode-org", "icu")}

PROGRAMS: list[dict] = [
    {
        "key": "google-patch-rewards", "company": "Google", "program": "Patch Rewards Program",
        "type": "PATCH_REWARDS",
        "official_url": "https://bughunters.google.com/open-source-security/patch-rewards",
        "rules_url": "https://bughunters.google.com/about/rules/4928084514701312",
        "scope_url": "https://raw.githubusercontent.com/google/bughunters/main/patch-rewards-program/scope.md",
        "eligible_repos": "Tier 1: lista em github.com/google/bughunters/blob/main/patch-rewards-program/scope.md; "
                          "Tier 2: projetos integrados ao OSS-Fuzz.",
        "scope": "Patches demonstráveis que melhorem a segurança de projetos em escopo (ex.: separação de "
                 "privilégios/sandboxing, endurecimento de alocador de memória).",
        "forbidden": None,
        "reward": "Faixa reportada pela imprensa especializada em out/2026: US$ 100 a US$ 15.000 por patch "
                  "(confirme na página de regras).",
        "technical_requirements": "Patch aceito upstream e demonstrável; verifique as regras atuais.",
        "disclosure": None, "ai_policy": None,
        "submission": "Formulário 'Submit patch' na página oficial do programa.",
        "status": "ativo em 2026-12-12 (página oficial acessível).",
        "match": {"orgs": [], "keywords": ["patch reward", "patch rewards", "recompensa por patch",
                                           "recompensam correc", "correcoes de seguranca", "oss-fuzz", "google"]},
        "sources": ["https://bughunters.google.com/about/rules/4928084514701312",
                    "https://thehackernews.com/2026/10/google-pauses-oss-product-bug-bounty.html"],
    },
    {
        "key": "google-oss-vrp", "company": "Google", "program": "Open Source Software Vulnerability Reward Program (OSS VRP)",
        "type": "VULNERABILITY_REWARDS",
        "official_url": "https://bughunters.google.com/open-source-security",
        "rules_url": "https://bughunters.google.com/about/rules/6521337925468160/google-open-source-software-vulnerability-reward-program-rules",
        "eligible_repos": "Software open source publicado pelo Google (organizações GitHub do Google), "
                          "incluindo configurações de repositório.",
        "scope": "Vulnerabilidades em OSS do Google, dependências de terceiros e configuração de repositórios.",
        "forbidden": "Serviços/plataformas de terceiros usados para manter o OSS (SCM, CI/CD, gerenciadores de "
                     "pacotes) estão fora de escopo.",
        "reward": "Por tier e tipo de vulnerabilidade (ver 'Reward Amounts' nas regras).",
        "technical_requirements": None, "disclosure": None, "ai_policy": None,
        "submission": "bughunters.google.com → Report Security Vulnerability.",
        "status": "ATENÇÃO: desde out/2026 o Google suspendeu relatórios de vulnerabilidade de PRODUTO no OSS VRP, "
                  "com atualização prometida para o 1º trimestre de 2027; relatórios de cadeia de suprimentos "
                  "seguiram abertos. Reverifique antes de submeter.",
        "match": {"orgs": ["google", "googleapis", "googlecloudplatform", "golang", "angular", "flutter",
                           "bazelbuild", "protocolbuffers"], "keywords": ["google oss", "oss vrp"]},
        "sources": ["https://bughunters.google.com/about/rules/6521337925468160/google-open-source-software-vulnerability-reward-program-rules",
                    "https://itsfoss.com/news/google-oss-vrp-product-reports-closed/"],
    },
    {
        "key": "kubernetes-h1", "company": "CNCF / Kubernetes", "program": "Kubernetes Bug Bounty (HackerOne)",
        "type": "BUG_BOUNTY",
        "official_url": "https://hackerone.com/kubernetes",
        "rules_url": "https://hackerone.com/kubernetes",
        "eligible_repos": "Código do Kubernetes e processos de build e release (ver política no HackerOne).",
        "scope": "Vulnerabilidades no código do Kubernetes e em seus processos de build/release.",
        "forbidden": "Vulnerabilidades em projetos dos quais o Kubernetes depende e que têm processo próprio "
                     "devem ser reportadas a esses projetos.",
        "reward": "Faixa anunciada no lançamento (2020): US$ 100 a US$ 10.000 — confirme a tabela atual.",
        "technical_requirements": None,
        "disclosure": "Data de divulgação pública negociada entre o Kubernetes Security Response Committee e quem reportou.",
        "ai_policy": None,
        "submission": "Relatório pelo programa no HackerOne.",
        "status": "programa listado no HackerOne (verificar se está aceitando submissões).",
        "match": {"orgs": ["kubernetes", "kubernetes-sigs", "kubernetes-csi"],
                  "keywords": ["kubernetes", "k8s", "kubelet", "kube-apiserver", "kubectl"]},
        "sources": ["https://kubernetes.io/blog/2020/01/14/kubernetes-bug-bounty-announcement/",
                    "https://hackerone.com/kubernetes/policy_versions"],
    },
    {
        "key": "microsoft-oss", "company": "Microsoft", "program": "Microsoft Open Source Bounty Program",
        "type": "BUG_BOUNTY",
        "official_url": "https://www.microsoft.com/en-us/msrc/opensourcebountyprogram",
        "rules_url": "https://www.microsoft.com/en-us/msrc/opensourcebountyprogram",
        "eligible_repos": "Repositórios open source elegíveis de propriedade da Microsoft (lista na página oficial).",
        "scope": "Vulnerabilidades em repositórios OSS elegíveis da Microsoft.",
        "forbidden": None,
        "reward": "US$ 300 a US$ 15.000 para submissões qualificadas.",
        "technical_requirements": "Seguir Coordinated Vulnerability Disclosure (CVD).",
        "disclosure": "CVD da Microsoft.", "ai_policy": None,
        "submission": "MSRC Researcher Portal.",
        "status": "listado na página de programas do MSRC em 2026-12-12.",
        "match": {"orgs": ["microsoft", "azure", "dotnet", "powershell"], "keywords": ["microsoft", "msrc"]},
        "sources": ["https://www.microsoft.com/en-us/msrc/opensourcebountyprogram",
                    "https://www.microsoft.com/msrc/bounty-programs"],
    },
    {
        "key": "mozilla-client", "company": "Mozilla", "program": "Client Security Bug Bounty (Firefox e apps)",
        "type": "BUG_BOUNTY",
        "official_url": "https://www.mozilla.org/security/client-bug-bounty/",
        "rules_url": "https://www.mozilla.org/security/bug-bounty/",
        "eligible_repos": "Firefox (Nightly mozilla-central, Beta, Release) e outros aplicativos cliente da Mozilla.",
        "scope": "Bugs de segurança cliente em código da Mozilla; bibliotecas de terceiros incorporadas ao "
                 "código cliente distribuído podem ser elegíveis.",
        "forbidden": "Produtos em fim de vida; configurações não padrão só às vezes.",
        "reward": "Até US$ 20.000 para vulnerabilidades crítica/alta potencialmente exploráveis.",
        "technical_requirements": "Bug original, não reportado antes, com reprodução clara.",
        "disclosure": None, "ai_policy": None,
        "submission": "Bugs cliente via Bugzilla (ver página do programa).",
        "status": "programa cliente ativo; o programa WEB da Mozilla está pausado desde 11/09/2026 "
                  "(reabertura prevista no 1º trimestre de 2027).",
        "match": {"orgs": ["mozilla", "mozilla-firefox", "mozilla-mobile"],
                  "keywords": ["mozilla", "firefox", "gecko", "spidermonkey"]},
        "sources": ["https://www.mozilla.org/security/client-bug-bounty/",
                    "https://www.mozilla.org/en-US/security/web-bug-bounty"],
    },
    {
        "key": "chrome-vrp", "company": "Google", "program": "Chrome Vulnerability Reward Program",
        "type": "VULNERABILITY_REWARDS",
        "official_url": "https://bughunters.google.com/about/rules/6744710187712512",
        "rules_url": "https://bughunters.google.com/about/rules/6744710187712512",
        "eligible_repos": "Navegador Chrome (inclui Chromium).",
        "scope": "Problemas de segurança que afetam o navegador Chrome.",
        "forbidden": None, "reward": None, "technical_requirements": None, "disclosure": None, "ai_policy": None,
        "submission": "Formulário do issue tracker do Chromium (ou formulário padrão do Bug Hunters).",
        "status": "listado no índice de programas do Google Bug Hunters em 2026-12-12.",
        "match": {"orgs": ["chromium"], "keywords": ["chromium", "chrome", "blink", "v8"]},
        "sources": ["https://bughunters.google.com/about/rules/6744710187712512"],
    },
    {
        "key": "meta", "company": "Meta", "program": "Meta Bug Bounty",
        "type": "BUG_BOUNTY",
        "official_url": "https://bugbounty.meta.com/",
        "rules_url": "https://bugbounty.meta.com/scope/",
        "eligible_repos": "A página oficial lista 'Open source' entre as tecnologias elegíveis; confira quais "
                          "projetos no escopo atual.",
        "scope": "Bugs de segurança em tecnologias Meta (inclui a categoria open source).",
        "forbidden": "Apps/sites de terceiros não controlados pela Meta.",
        "reward": None, "technical_requirements": None, "disclosure": None, "ai_policy": None,
        "submission": "https://www.facebook.com/whitehat/report/",
        "status": "ativo em 2026-12-12.",
        "match": {"orgs": ["facebook", "meta", "pytorch", "facebookresearch", "facebookincubator"],
                  "keywords": ["meta", "facebook", "react", "pytorch"]},
        "sources": ["https://bugbounty.meta.com/", "https://bugbounty.meta.com/scope/"],
    },
    {
        "key": "github", "company": "GitHub", "program": "GitHub Security Bug Bounty",
        "type": "BUG_BOUNTY",
        "official_url": "https://bounty.github.com/",
        "rules_url": "https://bounty.github.com/rules",
        "eligible_repos": "Serviços do GitHub (domínios listados). A MAIORIA dos repositórios open source está fora "
                          "de escopo — use o SECURITY.md de cada repositório.",
        "scope": "Domínios e serviços do GitHub listados na página de escopo.",
        "forbidden": "Conteúdo de usuários, a maioria dos repositórios OSS, domínios não listados.",
        "reward": None, "technical_requirements": None, "disclosure": None, "ai_policy": None,
        "submission": "Programa no HackerOne (hackerone.com/github).",
        "status": "ativo em 2026-12-12.",
        "match": {"orgs": ["github", "npm"], "keywords": ["github security", "github bounty"]},
        "sources": ["https://bounty.github.com/", "https://bounty.github.com/ineligible"],
    },
    {
        "key": "apache", "company": "Apache Software Foundation", "program": "ASF Security Team (divulgação coordenada)",
        "type": "DISCLOSURE_ONLY",
        "official_url": "https://security.apache.org/report-code/",
        "rules_url": "https://apache.org/security",
        "eligible_repos": "Projetos da ASF (código liberado).",
        "scope": "Vulnerabilidades em código liberado de projetos ASF; dependências têm processo próprio.",
        "forbidden": "Relatórios via huntr.com não são mais aceitos.",
        "reward": "A ASF não tem programa de bug bounty (sem recompensa financeira).",
        "technical_requirements": "Um e-mail em texto puro por vulnerabilidade.",
        "disclosure": "Reporte privado primeiro (security@apache.org).", "ai_policy": None,
        "submission": "security@apache.org (lista privada).",
        "status": "processo ativo em 2026-12-12.",
        "match": {"orgs": ["apache"], "keywords": ["apache", "asf", "tomcat", "kafka", "struts", "httpd"]},
        "sources": ["https://security.apache.org/blog/credits", "https://security.apache.org/resources",
                    "https://security.apache.org/huntr/"],
    },
    {
        "key": "ibb", "company": "HackerOne", "program": "Internet Bug Bounty (IBB)",
        "type": "BUG_BOUNTY",
        "official_url": "https://hackerone.com/ibb",
        "rules_url": "https://hackerone.com/ibb/policy_versions",
        "eligible_repos": "Projetos open source e de infraestrutura da internet participantes.",
        "scope": None, "forbidden": None,
        "reward": "Modelo de pool: historicamente 80% para quem encontra e 20% para o projeto.",
        "technical_requirements": None, "disclosure": None, "ai_policy": None,
        "submission": "HackerOne.",
        "status": "PAUSADO para novas submissões desde 27/03/2026.",
        "match": {"orgs": [], "keywords": ["internet bug bounty", "ibb"]},
        "sources": ["https://hackerone.com/ibb/policy_versions", "https://docs.hackerone.com/organizations/internet-bug-bounty.html"],
    },
]

GENERIC_OSS = {
    "key": "oss-no-reward", "company": "(mantenedores do projeto)", "program": "Divulgação coordenada via SECURITY.md",
    "type": "DISCLOSURE_ONLY", "official_url": None, "rules_url": None,
    "eligible_repos": "O próprio repositório.", "scope": "Definido no SECURITY.md do projeto (se existir).",
    "forbidden": None, "reward": "Nenhuma recompensa financeira presumida.", "technical_requirements": None,
    "disclosure": "Seguir o SECURITY.md / política de segurança do projeto.", "ai_policy": None,
    "submission": "Conforme SECURITY.md ou GitHub Private Vulnerability Reporting, se habilitado.",
    "status": "contribuição open source sem programa de recompensa identificado.",
    "match": {"orgs": [], "keywords": []}, "sources": [],
}

TYPE_PT = {"BUG_BOUNTY": "Bug Bounty", "PATCH_REWARDS": "Patch Rewards",
           "VULNERABILITY_REWARDS": "Vulnerability Rewards", "DISCLOSURE_ONLY": "Divulgação sem recompensa financeira"}
