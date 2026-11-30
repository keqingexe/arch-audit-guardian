export type Lang = "tr" | "en" | "de" | "ru" | "pt" | "es" | "fr" | "ja" | "ko" | "zh";

export const languageNames: Record<Lang, string> = {
  tr: "Türkçe",
  en: "English",
  de: "Deutsch",
  ru: "Русский",
  pt: "Português",
  es: "Español",
  fr: "Français",
  ja: "日本語",
  ko: "한국어",
  zh: "简体中文",
};

export interface AuditTranslation {
  title: string;
  desc: string;
}

export interface TranslationSchema {
  subtitle: string;
  navOverview: string;
  navNetwork: string;
  navKernel: string;
  navSuid: string;
  navLogs: string;
  host: string;
  uptime: string;
  memory: string;
  packagesInstalled: string;
  downloadReport: string;
  scanSystem: string;
  scanning: string;
  scoreLabelExcellent: string;
  scoreLabelMedium: string;
  scoreLabelCritical: string;
  securityIndex: string;
  improvementsFound: string;
  openPortsCard: string;
  openPortsSub: string;
  suidCard: string;
  suidSub: string;
  failedLoginsCard: string;
  failedLoginsSub: string;
  findingsHeader: string;
  apply: string;
  portsTableHeader: string;
  colProto: string;
  colPort: string;
  colAddr: string;
  colProc: string;
  colAction: string;
  blockPort: string;
  blocking: string;
  killProc: string;
  killing: string;
  suidHeader: string;
  colPath: string;
  colType: string;
  colMode: string;
  colStatus: string;
  unusualBadge: string;
  standardBadge: string;
  logsHeader: string;
  noFailedLogins: string;
  copiedToast: string;
  reportToast: string;
  audits: Record<string, AuditTranslation>;
}

export const translations: Record<Lang, TranslationSchema> = {
  tr: {
    subtitle: "Güvenlik Paketi v1.2",
    navOverview: "Genel Bakış",
    navNetwork: "Ağ & Açık Portlar",
    navKernel: "Kernel & Sysctl",
    navSuid: "SUID & Yetki Analizi",
    navLogs: "Başarısız Girişler (24s)",
    host: "Sunucu",
    uptime: "Çalışma Süresi",
    memory: "Bellek",
    packagesInstalled: "Paket Yüklü",
    downloadReport: "Rapor İndir",
    scanSystem: "Sistemi Tara",
    scanning: "Taranıyor...",
    scoreLabelExcellent: "MÜKEMMEL",
    scoreLabelMedium: "ORTA RİSK",
    scoreLabelCritical: "KRİTİK",
    securityIndex: "Sistem Güvenlik Endeksi",
    improvementsFound: "adet iyileştirme önerisi tespit edildi.",
    openPortsCard: "Dışa Açık Portlar",
    openPortsSub: "0.0.0.0 / [::] dinleyen soket",
    suidCard: "SUID / SGID Dosyaları",
    suidSub: "olağandışı ikili dosya tespit edildi",
    failedLoginsCard: "Başarısız Girişler (24s)",
    failedLoginsSub: "sudo / sshd kimlik doğrulama hatası",
    findingsHeader: "Güvenlik Denetim Bulguları",
    apply: "Uygula",
    portsTableHeader: "Dışa Açık Ağ Soketleri ve Dinleyen Süreçler",
    colProto: "Protokol",
    colPort: "Port",
    colAddr: "Dinlenen Adres",
    colProc: "Uygulama / PID",
    colAction: "Hızlı Aksiyon",
    blockPort: "Portu Engelle",
    blocking: "Engelleniyor...",
    killProc: "Süreci Kapat",
    killing: "Kapatılıyor...",
    suidHeader: "SUID / SGID Yetkili İkili Dosya Denetimi",
    colPath: "Dosya Yolu",
    colType: "Bit Türü",
    colMode: "İzin Modu",
    colStatus: "Durum",
    unusualBadge: "OLAĞANDIŞI (RİSK)",
    standardBadge: "Standart Sistem",
    logsHeader: "Son 24 Saat Başarısız Giriş Denemeleri (journalctl)",
    noFailedLogins: "Son 24 saatte başarısız sudo veya SSH giriş denemesi kaydedilmedi.",
    copiedToast: "Komut panoya kopyalandı.",
    reportToast: "Denetim raporu JSON olarak indirildi.",
    audits: {
      cve_check: {
        title: "CVE Paket Zafiyetleri (arch-audit)",
        desc: "Arch Security Tracker veritabanındaki bilinen güvenlik açıkları ve yama durumu.",
      },
      firewall: {
        title: "Güvenlik Duvarı (Firewall)",
        desc: "Gelen ağ bağlantıları aktif bir güvenlik duvarı servisi tarafından filtreleniyor.",
      },
      open_ports: {
        title: "Dışa Açık Dinlenen Ağ Soketleri",
        desc: "0.0.0.0 veya [::] arayüzlerini dinleyen servislere yerel ağ üzerinden erişilebilir.",
      },
      ssh: {
        title: "SSH Sunucu Yapılandırması",
        desc: "SSH arka plan servisi ve doğrudan root girişi güvenlik politikası denetimi.",
      },
      shadow: {
        title: "/etc/shadow Dosya İzinleri",
        desc: "Parola özetlerinin (hash) tutulduğu dosya yetkisiz okumalara karşı korunuyor.",
      },
      aslr: {
        title: "ASLR (Bellek Adres Rastgeleleştirme)",
        desc: "Tam ASLR (2) bellek taşması (buffer overflow) istismarlarını zorlaştırır.",
      },
      dmesg: {
        title: "Kısıtlı Kernel Logları (dmesg_restrict)",
        desc: "Yetkisiz kullanıcıların dmesg üzerinden çekirdek adreslerini okumasını engeller.",
      },
      kptr: {
        title: "Kernel Pointer Gizleme (kptr_restrict)",
        desc: "/proc/kallsyms üzerinden çekirdek sembol adreslerinin sızmasını önler.",
      },
      ip_forward: {
        title: "IPv4 Paket Yönlendirme (IP Forwarding)",
        desc: "Sistem router veya VPN ağ geçidi değilse paket yönlendirme kapalı tutulmalıdır.",
      },
      suid_audit: {
        title: "SUID / SGID Yetkili İkili Dosyalar",
        desc: "Root yetkisiyle çalışan olağandışı dosyalar yetki yükseltme riski oluşturabilir.",
      },
    },
  },
  en: {
    subtitle: "Security Suite v1.2",
    navOverview: "Overview",
    navNetwork: "Network & Ports",
    navKernel: "Kernel & Sysctl",
    navSuid: "SUID & Privileges",
    navLogs: "Failed Logins (24h)",
    host: "Host",
    uptime: "Uptime",
    memory: "Memory",
    packagesInstalled: "Packages Installed",
    downloadReport: "Export JSON",
    scanSystem: "Scan System",
    scanning: "Scanning...",
    scoreLabelExcellent: "EXCELLENT",
    scoreLabelMedium: "MODERATE RISK",
    scoreLabelCritical: "CRITICAL",
    securityIndex: "System Security Index",
    improvementsFound: "security recommendations detected.",
    openPortsCard: "Exposed Ports",
    openPortsSub: "Sockets bound to 0.0.0.0 / [::]",
    suidCard: "SUID / SGID Binaries",
    suidSub: "unusual privileged binaries found",
    failedLoginsCard: "Failed Logins (24h)",
    failedLoginsSub: "sudo / sshd authentication failures",
    findingsHeader: "Security Audit Findings",
    apply: "Apply",
    portsTableHeader: "Exposed Network Sockets & Listening Processes",
    colProto: "Protocol",
    colPort: "Port",
    colAddr: "Bind Address",
    colProc: "Process / PID",
    colAction: "Quick Action",
    blockPort: "Block Port",
    blocking: "Blocking...",
    killProc: "Kill Process",
    killing: "Killing...",
    suidHeader: "SUID / SGID Privileged Binary Audit",
    colPath: "Binary Path",
    colType: "Bit Type",
    colMode: "Octal Mode",
    colStatus: "Classification",
    unusualBadge: "UNUSUAL (REVIEW)",
    standardBadge: "Standard System",
    logsHeader: "Last 24h Failed Authentication Attempts (journalctl)",
    noFailedLogins: "No failed sudo or SSH login attempts recorded in the last 24 hours.",
    copiedToast: "Command copied to clipboard.",
    reportToast: "Audit report exported as JSON.",
    audits: {
      cve_check: {
        title: "CVE Package Vulnerabilities (arch-audit)",
        desc: "Known vulnerabilities and upstream patch status from Arch Security Tracker.",
      },
      firewall: {
        title: "Firewall Service",
        desc: "Incoming network connections are actively filtered by a firewall daemon.",
      },
      open_ports: {
        title: "Exposed Listening Sockets",
        desc: "Services bound to 0.0.0.0 or [::] are reachable from the local network.",
      },
      ssh: {
        title: "SSH Daemon Configuration",
        desc: "SSH background service state and direct root login security policy check.",
      },
      shadow: {
        title: "/etc/shadow Permissions",
        desc: "Password hash storage is restricted from unprivileged users.",
      },
      aslr: {
        title: "ASLR (Address Space Layout Randomization)",
        desc: "Full ASLR (2) mitigates buffer overflow memory exploits.",
      },
      dmesg: {
        title: "Restricted Kernel Logs (dmesg_restrict)",
        desc: "Prevents unprivileged users from reading kernel memory pointers via dmesg.",
      },
      kptr: {
        title: "Kernel Pointer Hiding (kptr_restrict)",
        desc: "Hides exposed kernel symbols in /proc/kallsyms.",
      },
      ip_forward: {
        title: "IPv4 Packet Forwarding",
        desc: "Should remain disabled unless acting as a router or VPN gateway.",
      },
      suid_audit: {
        title: "SUID / SGID Privileged Binaries",
        desc: "Non-standard binaries with SUID/SGID bit set can pose privilege escalation risks.",
      },
    },
  },
  de: {
    subtitle: "Sicherheitspaket v1.2",
    navOverview: "Übersicht",
    navNetwork: "Netzwerk & Ports",
    navKernel: "Kernel & Sysctl",
    navSuid: "SUID & Rechte",
    navLogs: "Fehlgeschlagene Logins",
    host: "Host",
    uptime: "Laufzeit",
    memory: "Speicher",
    packagesInstalled: "Pakete installiert",
    downloadReport: "Bericht exportieren",
    scanSystem: "System scannen",
    scanning: "Scanne...",
    scoreLabelExcellent: "EXZELLENT",
    scoreLabelMedium: "MITTLERES RISIKO",
    scoreLabelCritical: "KRITISCH",
    securityIndex: "Systemsicherheitsindex",
    improvementsFound: "Verbesserungsvorschläge erkannt.",
    openPortsCard: "Offene Ports",
    openPortsSub: "Sockets auf 0.0.0.0 / [::]",
    suidCard: "SUID / SGID Binaries",
    suidSub: "ungewöhnliche Dateien erkannt",
    failedLoginsCard: "Fehlgeschlagene Logins",
    failedLoginsSub: "sudo / sshd Anmeldefehler (24h)",
    findingsHeader: "Sicherheitsaudit-Ergebnisse",
    apply: "Anwenden",
    portsTableHeader: "Offene Netzwerk-Sockets & Prozesse",
    colProto: "Protokoll",
    colPort: "Port",
    colAddr: "Adresse",
    colProc: "Prozess / PID",
    colAction: "Schnellaktion",
    blockPort: "Port blockieren",
    blocking: "Blockiere...",
    killProc: "Prozess beenden",
    killing: "Beende...",
    suidHeader: "SUID / SGID Privilegierte Dateien",
    colPath: "Dateipfad",
    colType: "Bit-Typ",
    colMode: "Modus",
    colStatus: "Status",
    unusualBadge: "UNGEWÖHNLICH",
    standardBadge: "Standard-System",
    logsHeader: "Fehlgeschlagene Anmeldeversuche (24 Std.)",
    noFailedLogins: "Keine fehlgeschlagenen sudo- oder SSH-Versuche in den letzten 24 Stunden.",
    copiedToast: "Befehl in die Zwischenablage kopiert.",
    reportToast: "Audit-Bericht als JSON gespeichert.",
    audits: {
      cve_check: {
        title: "CVE-Paketschwachstellen (arch-audit)",
        desc: "Bekannte Schwachstellen und Patch-Status aus dem Arch Security Tracker.",
      },
      firewall: {
        title: "Firewall-Dienst",
        desc: "Eingehende Netzwerkverbindungen werden aktiv durch eine Firewall gefiltert.",
      },
      open_ports: {
        title: "Offene Netzwerk-Sockets",
        desc: "Dienste auf 0.0.0.0 oder [::] sind im lokalen Netzwerk erreichbar.",
      },
      ssh: {
        title: "SSH-Daemon-Konfiguration",
        desc: "Prüfung des SSH-Dienststatus und der Root-Login-Richtlinie.",
      },
      shadow: {
        title: "/etc/shadow Dateiberechtigungen",
        desc: "Passwort-Hashes sind vor unbefugtem Zugriff geschützt.",
      },
      aslr: {
        title: "ASLR (Adressraum-Randomisierung)",
        desc: "Vollständiges ASLR (2) erschwert Buffer-Overflow-Angriffe.",
      },
      dmesg: {
        title: "Eingeschränkte Kernel-Logs (dmesg_restrict)",
        desc: "Verhindert das Auslesen von Kernel-Adressen durch normale Benutzer.",
      },
      kptr: {
        title: "Kernel-Pointer verbergen (kptr_restrict)",
        desc: "Verbirgt Kernel-Symbole in /proc/kallsyms.",
      },
      ip_forward: {
        title: "IPv4-Paketweiterleitung",
        desc: "Sollte deaktiviert bleiben, sofern kein Router oder VPN betrieben wird.",
      },
      suid_audit: {
        title: "SUID / SGID Privilegierte Dateien",
        desc: "Ungewöhnliche Dateien mit SUID/SGID-Bit können ein Sicherheitsrisiko darstellen.",
      },
    },
  },
  ru: {
    subtitle: "Пакет безопасности v1.2",
    navOverview: "Обзор",
    navNetwork: "Сеть и порты",
    navKernel: "Ядро и Sysctl",
    navSuid: "SUID и привилегии",
    navLogs: "Неудачные входы (24ч)",
    host: "Хост",
    uptime: "Аптайм",
    memory: "Память",
    packagesInstalled: "пакетов установлено",
    downloadReport: "Скачать JSON",
    scanSystem: "Сканировать",
    scanning: "Сканирование...",
    scoreLabelExcellent: "ОТЛИЧНО",
    scoreLabelMedium: "СРЕДНИЙ РИСК",
    scoreLabelCritical: "КРИТИЧЕСКИЙ",
    securityIndex: "Индекс безопасности системы",
    improvementsFound: "рекомендаций по улучшению найдено.",
    openPortsCard: "Открытые порты",
    openPortsSub: "Сокеты на 0.0.0.0 / [::]",
    suidCard: "Файлы SUID / SGID",
    suidSub: "необычных бинарных файлов найдено",
    failedLoginsCard: "Ошибки входа (24ч)",
    failedLoginsSub: "ошибки аутентификации sudo / sshd",
    findingsHeader: "Результаты аудита безопасности",
    apply: "Применить",
    portsTableHeader: "Открытые сетевые сокеты и процессы",
    colProto: "Протокол",
    colPort: "Порт",
    colAddr: "Адрес",
    colProc: "Процесс / PID",
    colAction: "Действие",
    blockPort: "Заблокировать",
    blocking: "Блокировка...",
    killProc: "Завершить",
    killing: "Завершение...",
    suidHeader: "Аудит бинарных файлов SUID / SGID",
    colPath: "Путь к файлу",
    colType: "Тип бита",
    colMode: "Права",
    colStatus: "Статус",
    unusualBadge: "НЕОБЫЧНЫЙ (РИСК)",
    standardBadge: "Системный",
    logsHeader: "Неудачные попытки входа за 24 часа (journalctl)",
    noFailedLogins: "За последние 24 часа неудачных попыток входа sudo или SSH не зафиксировано.",
    copiedToast: "Команда скопирована в буфер обмена.",
    reportToast: "Отчет аудита сохранен в формате JSON.",
    audits: {
      cve_check: {
        title: "Уязвимости пакетов CVE (arch-audit)",
        desc: "Известные уязвимости и статус патчей из базы Arch Security Tracker.",
      },
      firewall: {
        title: "Служба межсетевого экрана (Firewall)",
        desc: "Входящие сетевые подключения активно фильтруются брандмауэром.",
      },
      open_ports: {
        title: "Открытые сетевые сокеты",
        desc: "Службы, привязанные к 0.0.0.0 или [::], доступны из локальной сети.",
      },
      ssh: {
        title: "Конфигурация SSH-сервера",
        desc: "Проверка состояния службы SSH и политики прямого входа root.",
      },
      shadow: {
        title: "Права доступа к /etc/shadow",
        desc: "Хранилище хешей паролей защищено от чтения обычными пользователями.",
      },
      aslr: {
        title: "ASLR (Рандомизация адресного пространства)",
        desc: "Полный ASLR (2) усложняет эксплуатацию переполнения буфера.",
      },
      dmesg: {
        title: "Ограничение логов ядра (dmesg_restrict)",
        desc: "Запрещает обычным пользователям читать адреса ядра через dmesg.",
      },
      kptr: {
        title: "Скрытие указателей ядра (kptr_restrict)",
        desc: "Скрывает символы ядра в /proc/kallsyms.",
      },
      ip_forward: {
        title: "Пересылка пакетов IPv4",
        desc: "Должна быть отключена, если система не является роутером или VPN-шлюзом.",
      },
      suid_audit: {
        title: "Привилегированные файлы SUID / SGID",
        desc: "Нестандартные файлы с битом SUID/SGID могут нести риск повышения привилегий.",
      },
    },
  },
  pt: {
    subtitle: "Suíte de Segurança v1.2",
    navOverview: "Visão Geral",
    navNetwork: "Rede e Portas",
    navKernel: "Kernel e Sysctl",
    navSuid: "SUID e Privilégios",
    navLogs: "Falhas de Login (24h)",
    host: "Host",
    uptime: "Tempo Ativo",
    memory: "Memória",
    packagesInstalled: "Pacotes Instalados",
    downloadReport: "Exportar JSON",
    scanSystem: "Escanear Sistema",
    scanning: "Escaneando...",
    scoreLabelExcellent: "EXCELENTE",
    scoreLabelMedium: "RISCO MODERADO",
    scoreLabelCritical: "CRÍTICO",
    securityIndex: "Índice de Segurança do Sistema",
    improvementsFound: "recomendações de segurança detectadas.",
    openPortsCard: "Portas Expostas",
    openPortsSub: "Sockets vinculados a 0.0.0.0 / [::]",
    suidCard: "Binários SUID / SGID",
    suidSub: "binários privilegiados incomuns encontrados",
    failedLoginsCard: "Falhas de Login (24h)",
    failedLoginsSub: "falhas de autenticação sudo / sshd",
    findingsHeader: "Resultados da Auditoria de Segurança",
    apply: "Aplicar",
    portsTableHeader: "Sockets de Rede Expostos e Processos",
    colProto: "Protocolo",
    colPort: "Porta",
    colAddr: "Endereço",
    colProc: "Processo / PID",
    colAction: "Ação Rápida",
    blockPort: "Bloquear Porta",
    blocking: "Bloqueando...",
    killProc: "Encerrar Processo",
    killing: "Encerrando...",
    suidHeader: "Auditoria de Binários Privilegiados SUID / SGID",
    colPath: "Caminho do Arquivo",
    colType: "Tipo de Bit",
    colMode: "Modo Octal",
    colStatus: "Classificação",
    unusualBadge: "INCOMUM (REVISAR)",
    standardBadge: "Sistema Padrão",
    logsHeader: "Tentativas de Login Falhas nas Últimas 24h (journalctl)",
    noFailedLogins: "Nenhuma tentativa de login sudo ou SSH falhou nas últimas 24 horas.",
    copiedToast: "Comando copiado para a área de transferência.",
    reportToast: "Relatório de auditoria exportado como JSON.",
    audits: {
      cve_check: {
        title: "Vulnerabilidades de Pacotes CVE (arch-audit)",
        desc: "Vulnerabilidades conhecidas e status de correção do Arch Security Tracker.",
      },
      firewall: {
        title: "Serviço de Firewall",
        desc: "As conexões de rede recebidas são filtradas ativamente por um firewall.",
      },
      open_ports: {
        title: "Sockets de Rede Expostos",
        desc: "Serviços vinculados a 0.0.0.0 ou [::] estão acessíveis na rede local.",
      },
      ssh: {
        title: "Configuração do Servidor SSH",
        desc: "Verificação do estado do serviço SSH e política de login direto como root.",
      },
      shadow: {
        title: "Permissões de /etc/shadow",
        desc: "O armazenamento de hashes de senha é restrito a usuários privilegiados.",
      },
      aslr: {
        title: "ASLR (Randomização de Espaço de Endereço)",
        desc: "ASLR completo (2) mitiga explorações de estouro de buffer na memória.",
      },
      dmesg: {
        title: "Logs do Kernel Restritos (dmesg_restrict)",
        desc: "Impede que usuários comuns leiam ponteiros de memória do kernel via dmesg.",
      },
      kptr: {
        title: "Ocultação de Ponteiros do Kernel (kptr_restrict)",
        desc: "Oculta símbolos do kernel expostos em /proc/kallsyms.",
      },
      ip_forward: {
        title: "Encaminhamento de Pacotes IPv4",
        desc: "Deve permanecer desativado a menos que atue como roteador ou VPN.",
      },
      suid_audit: {
        title: "Binários Privilegiados SUID / SGID",
        desc: "Binários fora do padrão com bit SUID/SGID podem apresentar risco de escalonamento.",
      },
    },
  },
  es: {
    subtitle: "Suite de Seguridad v1.2",
    navOverview: "Resumen",
    navNetwork: "Red y Puertos",
    navKernel: "Kernel y Sysctl",
    navSuid: "SUID y Privilegios",
    navLogs: "Inicios Fallidos (24h)",
    host: "Host",
    uptime: "Tiempo Activo",
    memory: "Memoria",
    packagesInstalled: "Paquetes Instalados",
    downloadReport: "Exportar JSON",
    scanSystem: "Escanear Sistema",
    scanning: "Escaneando...",
    scoreLabelExcellent: "EXCELENTE",
    scoreLabelMedium: "RIESGO MODERADO",
    scoreLabelCritical: "CRÍTICO",
    securityIndex: "Índice de Seguridad del Sistema",
    improvementsFound: "recomendaciones de mejora detectadas.",
    openPortsCard: "Puertos Expuestos",
    openPortsSub: "Sockets enlazados a 0.0.0.0 / [::]",
    suidCard: "Binarios SUID / SGID",
    suidSub: "binarios privilegiados inusuales encontrados",
    failedLoginsCard: "Inicios Fallidos (24h)",
    failedLoginsSub: "fallos de autenticación sudo / sshd",
    findingsHeader: "Hallazgos de la Auditoría de Seguridad",
    apply: "Aplicar",
    portsTableHeader: "Sockets de Red Expuestos y Procesos",
    colProto: "Protocolo",
    colPort: "Puerto",
    colAddr: "Dirección",
    colProc: "Proceso / PID",
    colAction: "Acción Rápida",
    blockPort: "Bloquear Puerto",
    blocking: "Bloqueando...",
    killProc: "Terminar Proceso",
    killing: "Terminando...",
    suidHeader: "Auditoría de Binarios Privilegiados SUID / SGID",
    colPath: "Ruta del Archivo",
    colType: "Tipo de Bit",
    colMode: "Modo Octal",
    colStatus: "Clasificación",
    unusualBadge: "INUSUAL (REVISAR)",
    standardBadge: "Sistema Estándar",
    logsHeader: "Intentos de Autenticación Fallidos en 24h (journalctl)",
    noFailedLogins: "No se registraron intentos fallidos de sudo o SSH en las últimas 24 horas.",
    copiedToast: "Comando copiado al portapapeles.",
    reportToast: "Informe de auditoría exportado como JSON.",
    audits: {
      cve_check: {
        title: "Vulnerabilidades de Paquetes CVE (arch-audit)",
        desc: "Vulnerabilidades conocidas y estado de parches en Arch Security Tracker.",
      },
      firewall: {
        title: "Servicio de Cortafuegos (Firewall)",
        desc: "Las conexiones de red entrantes son filtradas activamente por un firewall.",
      },
      open_ports: {
        title: "Sockets de Red Expuestos",
        desc: "Los servicios vinculados a 0.0.0.0 o [::] son accesibles desde la red local.",
      },
      ssh: {
        title: "Configuración del Servidor SSH",
        desc: "Verificación del estado de SSH y política de inicio de sesión directo como root.",
      },
      shadow: {
        title: "Permisos de /etc/shadow",
        desc: "El almacenamiento de hashes de contraseñas está restringido a usuarios sin privilegios.",
      },
      aslr: {
        title: "ASLR (Aleatorización del Espacio de Direcciones)",
        desc: "ASLR completo (2) mitiga los ataques de desbordamiento de búfer.",
      },
      dmesg: {
        title: "Registros del Kernel Restringidos (dmesg_restrict)",
        desc: "Evita que usuarios sin privilegios lean punteros del kernel mediante dmesg.",
      },
      kptr: {
        title: "Ocultación de Punteros del Kernel (kptr_restrict)",
        desc: "Oculta los símbolos del kernel expuestos en /proc/kallsyms.",
      },
      ip_forward: {
        title: "Reenvío de Paquetes IPv4",
        desc: "Debe permanecer desactivado a menos que actúe como enrutador o VPN.",
      },
      suid_audit: {
        title: "Binarios Privilegiados SUID / SGID",
        desc: "Los binarios no estándar con bit SUID/SGID pueden suponer riesgos de escalada.",
      },
    },
  },
  fr: {
    subtitle: "Suite de Sécurité v1.2",
    navOverview: "Vue d'ensemble",
    navNetwork: "Réseau & Ports",
    navKernel: "Noyau & Sysctl",
    navSuid: "SUID & Privilèges",
    navLogs: "Échecs de connexion (24h)",
    host: "Hôte",
    uptime: "Disponibilité",
    memory: "Mémoire",
    packagesInstalled: "Paquets installés",
    downloadReport: "Exporter JSON",
    scanSystem: "Analyser",
    scanning: "Analyse...",
    scoreLabelExcellent: "EXCELLENT",
    scoreLabelMedium: "RISQUE MODÉRÉ",
    scoreLabelCritical: "CRITIQUE",
    securityIndex: "Indice de Sécurité du Système",
    improvementsFound: "recommandations de sécurité détectées.",
    openPortsCard: "Ports Exposés",
    openPortsSub: "Sockets liés à 0.0.0.0 / [::]",
    suidCard: "Binaires SUID / SGID",
    suidSub: "binaires privilégiés inhabituels trouvés",
    failedLoginsCard: "Échecs de connexion (24h)",
    failedLoginsSub: "échecs d'authentification sudo / sshd",
    findingsHeader: "Résultats de l'Audit de Sécurité",
    apply: "Appliquer",
    portsTableHeader: "Sockets Réseau Exposés et Processus",
    colProto: "Protocole",
    colPort: "Port",
    colAddr: "Adresse",
    colProc: "Processus / PID",
    colAction: "Action Rapide",
    blockPort: "Bloquer le port",
    blocking: "Blocage...",
    killProc: "Tuer le processus",
    killing: "Arrêt...",
    suidHeader: "Audit des Binaires Privilégiés SUID / SGID",
    colPath: "Chemin du fichier",
    colType: "Type de bit",
    colMode: "Mode octal",
    colStatus: "Classification",
    unusualBadge: "INHABITUEL (RISQUE)",
    standardBadge: "Système Standard",
    logsHeader: "Tentatives de connexion échouées sur 24h (journalctl)",
    noFailedLogins: "Aucune tentative de connexion sudo ou SSH échouée au cours des dernières 24 heures.",
    copiedToast: "Commande copiée dans le presse-papiers.",
    reportToast: "Rapport d'audit exporté au format JSON.",
    audits: {
      cve_check: {
        title: "Vulnérabilités des paquets CVE (arch-audit)",
        desc: "Vulnérabilités connues et état des correctifs depuis Arch Security Tracker.",
      },
      firewall: {
        title: "Service Pare-feu (Firewall)",
        desc: "Les connexions réseau entrantes sont activement filtrées par un pare-feu.",
      },
      open_ports: {
        title: "Sockets Réseau Exposés",
        desc: "Les services liés à 0.0.0.0 ou [::] sont accessibles depuis le réseau local.",
      },
      ssh: {
        title: "Configuration du démon SSH",
        desc: "Vérification de l'état SSH et de la politique de connexion directe en root.",
      },
      shadow: {
        title: "Permissions de /etc/shadow",
        desc: "Le stockage des empreintes de mots de passe est protégé contre la lecture.",
      },
      aslr: {
        title: "ASLR (Randomisation de l'espace d'adressage)",
        desc: "L'ASLR complet (2) atténue les exploits de dépassement de mémoire tampon.",
      },
      dmesg: {
        title: "Journaux du noyau restreints (dmesg_restrict)",
        desc: "Empêche les utilisateurs non privilégiés de lire les pointeurs du noyau.",
      },
      kptr: {
        title: "Masquage des pointeurs du noyau (kptr_restrict)",
        desc: "Masque les symboles du noyau exposés dans /proc/kallsyms.",
      },
      ip_forward: {
        title: "Transfert de paquets IPv4",
        desc: "Doit rester désactivé sauf si le système agit comme routeur ou VPN.",
      },
      suid_audit: {
        title: "Binaires Privilégiés SUID / SGID",
        desc: "Les binaires non standard avec bit SUID/SGID présentent un risque d'élévation.",
      },
    },
  },
  ja: {
    subtitle: "セキュリティスイート v1.2",
    navOverview: "概要",
    navNetwork: "ネットワークとポート",
    navKernel: "カーネルとSysctl",
    navSuid: "SUIDと権限監査",
    navLogs: "ログイン失敗 (24時間)",
    host: "ホスト",
    uptime: "稼働時間",
    memory: "メモリ",
    packagesInstalled: "パッケージ数",
    downloadReport: "JSON出力",
    scanSystem: "スキャン開始",
    scanning: "スキャン中...",
    scoreLabelExcellent: "非常に安全",
    scoreLabelMedium: "中程度のリスク",
    scoreLabelCritical: "危険",
    securityIndex: "システムセキュリティ指数",
    improvementsFound: "件の改善推奨事項が見つかりました。",
    openPortsCard: "外部公開ポート",
    openPortsSub: "0.0.0.0 / [::] で待機中のソケット",
    suidCard: "SUID / SGID バイナリ",
    suidSub: "件の非標準特権バイナリを検出",
    failedLoginsCard: "ログイン失敗 (24時間)",
    failedLoginsSub: "sudo / sshd 認証エラー",
    findingsHeader: "セキュリティ監査結果",
    apply: "適用",
    portsTableHeader: "公開ネットワークソケットと待機プロセス",
    colProto: "プロトコル",
    colPort: "ポート",
    colAddr: "バインドアドレス",
    colProc: "プロセス / PID",
    colAction: "クイック操作",
    blockPort: "ポート遮断",
    blocking: "遮断中...",
    killProc: "プロセス終了",
    killing: "終了中...",
    suidHeader: "SUID / SGID 特権バイナリ監査",
    colPath: "ファイルパス",
    colType: "ビット種別",
    colMode: "権限モード",
    colStatus: "分類",
    unusualBadge: "非標準 (要確認)",
    standardBadge: "標準システム",
    logsHeader: "過去24時間の認証失敗履歴 (journalctl)",
    noFailedLogins: "過去24時間に失敗した sudo または SSH ログイン試行はありません。",
    copiedToast: "コマンドをクリップボードにコピーしました。",
    reportToast: "監査レポートをJSONとして保存しました。",
    audits: {
      cve_check: {
        title: "CVEパッケージ脆弱性 (arch-audit)",
        desc: "Arch Security Trackerに基づく既知の脆弱性とパッチ状況。",
      },
      firewall: {
        title: "ファイアウォールサービス",
        desc: "着信ネットワーク接続はファイアウォールによってフィルタリングされています。",
      },
      open_ports: {
        title: "外部公開リスニングソケット",
        desc: "0.0.0.0 または [::] にバインドされたサービスはローカルネットワークから到達可能です。",
      },
      ssh: {
        title: "SSHデーモン設定",
        desc: "SSHサービスの稼働状態とroot直接ログイン制限ポリシーの監査。",
      },
      shadow: {
        title: "/etc/shadow ファイル権限",
        desc: "パスワードハッシュの保存ファイルは一般ユーザーの読み取りから保護されています。",
      },
      aslr: {
        title: "ASLR (アドレス空間配置のランダム化)",
        desc: "完全なASLR (2) によりバッファオーバーフロー攻撃を困難にします。",
      },
      dmesg: {
        title: "カーネルログ制限 (dmesg_restrict)",
        desc: "一般ユーザーがdmesg経由でカーネルメモリアドレスを読み取るのを防ぎます。",
      },
      kptr: {
        title: "カーネルポインタ隠蔽 (kptr_restrict)",
        desc: "/proc/kallsyms 内のカーネルシンボルアドレスの漏洩を防ぎます。",
      },
      ip_forward: {
        title: "IPv4 パケット転送",
        desc: "ルーターやVPNゲートウェイとして機能しない限り無効にする必要があります。",
      },
      suid_audit: {
        title: "SUID / SGID 特権バイナリ",
        desc: "SUID/SGIDビットが設定された非標準ファイルは権限昇格のリスクがあります。",
      },
    },
  },
  ko: {
    subtitle: "보안 스위트 v1.2",
    navOverview: "개요",
    navNetwork: "네트워크 및 포트",
    navKernel: "커널 및 Sysctl",
    navSuid: "SUID 및 권한 분석",
    navLogs: "로그인 실패 (24시간)",
    host: "호스트",
    uptime: "가동 시간",
    memory: "메모리",
    packagesInstalled: "설치된 패키지",
    downloadReport: "JSON 내보내기",
    scanSystem: "시스템 스캔",
    scanning: "스캔 중...",
    scoreLabelExcellent: "매우 안전",
    scoreLabelMedium: "중간 위험",
    scoreLabelCritical: "심각",
    securityIndex: "시스템 보안 지수",
    improvementsFound: "개의 보안 개선 권장 사항이 감지되었습니다.",
    openPortsCard: "외부 노출 포트",
    openPortsSub: "0.0.0.0 / [::] 수신 소켓",
    suidCard: "SUID / SGID 바이너리",
    suidSub: "개의 비표준 권한 파일 발견",
    failedLoginsCard: "로그인 실패 (24시간)",
    failedLoginsSub: "sudo / sshd 인증 실패",
    findingsHeader: "보안 감사 결과",
    apply: "적용",
    portsTableHeader: "노출된 네트워크 소켓 및 수신 프로세스",
    colProto: "프로토콜",
    colPort: "포트",
    colAddr: "수신 주소",
    colProc: "프로세스 / PID",
    colAction: "빠른 작업",
    blockPort: "포트 차단",
    blocking: "차단 중...",
    killProc: "프로세스 종료",
    killing: "종료 중...",
    suidHeader: "SUID / SGID 권한 바이너리 감사",
    colPath: "파일 경로",
    colType: "비트 유형",
    colMode: "권한 모드",
    colStatus: "상태",
    unusualBadge: "비표준 (검토 필요)",
    standardBadge: "표준 시스템",
    logsHeader: "최근 24시간 인증 실패 기록 (journalctl)",
    noFailedLogins: "최근 24시간 동안 실패한 sudo 또는 SSH 로그인 시도가 없습니다.",
    copiedToast: "명령어가 클립보드에 복사되었습니다.",
    reportToast: "감사 보고서가 JSON으로 저장되었습니다.",
    audits: {
      cve_check: {
        title: "CVE 패키지 취약점 (arch-audit)",
        desc: "Arch Security Tracker의 알려진 보안 취약점 및 패치 상태.",
      },
      firewall: {
        title: "방화벽 서비스 (Firewall)",
        desc: "들어오는 네트워크 연결이 방화벽에 의해 능동적으로 필터링됩니다.",
      },
      open_ports: {
        title: "외부 노출 수신 소켓",
        desc: "0.0.0.0 또는 [::]에 바인딩된 서비스는 로컬 네트워크에서 접근할 수 있습니다.",
      },
      ssh: {
        title: "SSH 데몬 구성",
        desc: "SSH 백그라운드 서비스 상태 및 직접 root 로그인 보안 정책 점검.",
      },
      shadow: {
        title: "/etc/shadow 파일 권한",
        desc: "비밀번호 해시 저장소가 일반 사용자의 접근으로부터 보호됩니다.",
      },
      aslr: {
        title: "ASLR (주소 공간 배치 난수화)",
        desc: "전체 ASLR (2)은 버퍼 오버플로우 메모리 공격을 완화합니다.",
      },
      dmesg: {
        title: "커널 로그 제한 (dmesg_restrict)",
        desc: "일반 사용자가 dmesg를 통해 커널 메모리 포인터를 읽는 것을 방지합니다.",
      },
      kptr: {
        title: "커널 포인터 숨기기 (kptr_restrict)",
        desc: "/proc/kallsyms에 노출된 커널 심볼 주소를 숨깁니다.",
      },
      ip_forward: {
        title: "IPv4 패킷 포워딩",
        desc: "라우터나 VPN 게이트웨이로 작동하지 않는 한 비활성화해야 합니다.",
      },
      suid_audit: {
        title: "SUID / SGID 권한 바이너리",
        desc: "SUID/SGID 비트가 설정된 비표준 파일은 권한 상승 위험을 초래할 수 있습니다.",
      },
    },
  },
  zh: {
    subtitle: "安全套件 v1.2",
    navOverview: "概览",
    navNetwork: "网络与端口",
    navKernel: "内核与 Sysctl",
    navSuid: "SUID 权限审计",
    navLogs: "登录失败记录 (24小时)",
    host: "主机名",
    uptime: "运行时间",
    memory: "内存占用",
    packagesInstalled: "已安装软件包",
    downloadReport: "导出 JSON",
    scanSystem: "扫描系统",
    scanning: "正在扫描...",
    scoreLabelExcellent: "极佳",
    scoreLabelMedium: "中等风险",
    scoreLabelCritical: "高危",
    securityIndex: "系统安全指数",
    improvementsFound: "项安全改进建议。",
    openPortsCard: "对外开放端口",
    openPortsSub: "监听 0.0.0.0 / [::] 的套接字",
    suidCard: "SUID / SGID 文件",
    suidSub: "个异常特权二进制文件",
    failedLoginsCard: "失败登录 (24小时)",
    failedLoginsSub: "sudo / sshd 身份验证失败",
    findingsHeader: "安全审计发现",
    apply: "应用修复",
    portsTableHeader: "对外开放的网络套接字与监听进程",
    colProto: "协议",
    colPort: "端口",
    colAddr: "监听地址",
    colProc: "进程 / PID",
    colAction: "快捷操作",
    blockPort: "封锁端口",
    blocking: "封锁中...",
    killProc: "终止进程",
    killing: "终止中...",
    suidHeader: "SUID / SGID 特权二进制文件审计",
    colPath: "文件路径",
    colType: "权限位类型",
    colMode: "八进制权限",
    colStatus: "状态分类",
    unusualBadge: "异常 (需审查)",
    standardBadge: "标准系统文件",
    logsHeader: "过去 24 小时身份验证失败记录 (journalctl)",
    noFailedLogins: "过去 24 小时内未记录到失败的 sudo 或 SSH 登录尝试。",
    copiedToast: "命令已复制到剪贴板。",
    reportToast: "审计报告已导出为 JSON。",
    audits: {
      cve_check: {
        title: "CVE 软件包漏洞 (arch-audit)",
        desc: "来自 Arch Security Tracker 的已知安全漏洞与补丁状态。",
      },
      firewall: {
        title: "防火墙服务 (Firewall)",
        desc: "传入的网络连接正由活跃的防火墙服务进行过滤。",
      },
      open_ports: {
        title: "对外开放的监听套接字",
        desc: "绑定到 0.0.0.0 或 [::] 的服务可从局域网访问。",
      },
      ssh: {
        title: "SSH 守护进程配置",
        desc: "检查 SSH 后台服务状态及禁止 root 直接登录的安全策略。",
      },
      shadow: {
        title: "/etc/shadow 文件权限",
        desc: "密码哈希存储文件已限制非特权用户的读取访问。",
      },
      aslr: {
        title: "ASLR (地址空间布局随机化)",
        desc: "完全启用 ASLR (2) 可有效缓解缓冲区溢出内存攻击。",
      },
      dmesg: {
        title: "受限的内核日志 (dmesg_restrict)",
        desc: "防止非特权用户通过 dmesg 读取内核内存指针。",
      },
      kptr: {
        title: "内核指针隐藏 (kptr_restrict)",
        desc: "隐藏 /proc/kallsyms 中暴露的内核符号地址。",
      },
      ip_forward: {
        title: "IPv4 数据包转发",
        desc: "除非作为路由器或 VPN 网关，否则应保持禁用状态。",
      },
      suid_audit: {
        title: "SUID / SGID 特权二进制文件",
        desc: "设置了 SUID/SGID 位的非标准文件可能带来权限提升风险。",
      },
    },
  },
};

export interface ExtraTranslations {
  navServices: string;
  navHardening: string;
  navHistory: string;
  ignoreBtn: string;
  unignoreBtn: string;
  ignoredBadge: string;
  applyProfile: string;
  applying: string;
  rollbackSysctl: string;
  profilesHeader: string;
  profilesDesc: string;
  diffCurrent: string;
  diffTarget: string;
  systemdHeader: string;
  colUnit: string;
  colExposure: string;
  colPredicate: string;
  historyHeader: string;
  bgMonitorTitle: string;
  bgMonitorDesc: string;
  bgMonitorActive: string;
  bgMonitorInactive: string;
  bgMonitorToggleOn: string;
  bgMonitorToggleOff: string;
  exportJson: string;
  exportMd: string;
  exportHtml: string;
  firewallLabel: string;
  scoreTrend: string;
}

const extraEn: ExtraTranslations = {
  navServices: "Systemd Services",
  navHardening: "Hardening Profiles",
  navHistory: "History & Monitor",
  ignoreBtn: "Ignore",
  unignoreBtn: "Restore",
  ignoredBadge: "IGNORED",
  applyProfile: "Apply Profile",
  applying: "Applying...",
  rollbackSysctl: "Rollback Sysctl Config",
  profilesHeader: "Kernel & Network Hardening Profiles",
  profilesDesc: "Preview sysctl changes and apply persistent rules to /etc/sysctl.d/99-arch-audit-guardian.conf.",
  diffCurrent: "Current",
  diffTarget: "Target",
  systemdHeader: "Systemd Service Sandbox Exposure",
  colUnit: "Unit",
  colExposure: "Exposure",
  colPredicate: "Predicate",
  historyHeader: "Scan History & Score Trend",
  bgMonitorTitle: "Background CVE Monitor (systemd --user)",
  bgMonitorDesc: "Periodically runs arch-audit in the background and sends desktop notifications for upgradable CVEs.",
  bgMonitorActive: "Active (Every 6h)",
  bgMonitorInactive: "Inactive",
  bgMonitorToggleOn: "Enable Monitor",
  bgMonitorToggleOff: "Disable Monitor",
  exportJson: "JSON",
  exportMd: "Markdown",
  exportHtml: "HTML",
  firewallLabel: "Firewall",
  scoreTrend: "from last scan",
};

const extraTr: ExtraTranslations = {
  navServices: "Systemd Servisleri",
  navHardening: "Sıkılaştırma Profilleri",
  navHistory: "Geçmiş & İzleme",
  ignoreBtn: "Yoksay",
  unignoreBtn: "Geri Al",
  ignoredBadge: "YOKSAYILDI",
  applyProfile: "Profili Uygula",
  applying: "Uygulanıyor...",
  rollbackSysctl: "Sysctl Ayarlarını Geri Al",
  profilesHeader: "Çekirdek & Ağ Sıkılaştırma Profilleri",
  profilesDesc: "Değişiklikleri önizleyin ve /etc/sysctl.d/99-arch-audit-guardian.conf dosyasına kalıcı olarak uygulayın.",
  diffCurrent: "Mevcut",
  diffTarget: "Hedef",
  systemdHeader: "Systemd Servis Sandbox Analizi",
  colUnit: "Servis (Unit)",
  colExposure: "Maruziyet",
  colPredicate: "Durum",
  historyHeader: "Tarama Geçmişi ve Skor Eğilimi",
  bgMonitorTitle: "Arka Plan CVE İzleyicisi (systemd --user)",
  bgMonitorDesc: "Arka planda periyodik olarak arch-audit çalıştırır ve güncellenebilir CVE bulunduğunda masaüstü bildirimi gönderir.",
  bgMonitorActive: "Aktif (6 saatte bir)",
  bgMonitorInactive: "Pasif",
  bgMonitorToggleOn: "İzleyiciyi Etkinleştir",
  bgMonitorToggleOff: "İzleyiciyi Kapat",
  exportJson: "JSON",
  exportMd: "Markdown",
  exportHtml: "HTML",
  firewallLabel: "Güvenlik Duvarı",
  scoreTrend: "son taramaya göre",
};

export function getExtraTranslations(lang: Lang): ExtraTranslations {
  if (lang === "tr") return extraTr;
  return extraEn;
}
