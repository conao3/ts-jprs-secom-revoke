import type { VerdictReason, VerdictStatus } from "./core/revocation-rules.ts"

export type Lang = "ja" | "en"

export type CutoffLabels = {
  tls: string
  jprs: string
  smime: string
  revocation: string
}

export type TimelineSource = "main" | "tlsZip" | "delayed" | "secom" | "nii" | "jprs"

export type TimelineEntry = {
  date: string
  event: string
  sources: TimelineSource[]
}

export type Messages = {
  countdownLabel: string
  countdownStarted: string
  days: string
  langSwitch: string
  pagesNav: string
  github: string
  tabs: { check: string; lab: string; incident: string }
  check: {
    heading: string
    lead: string
    inputLabel: string
    placeholder: string
    hint: string
    includeCt: string
    insertSample: string
    clear: string
    run: string
    running: string
    shortcut: string
    dropped: (count: number, max: number) => string
    ignoredBlocks: (count: number) => string
    emptyInput: string
    resultsLabel: string
    filterLabel: string
    all: string
    exportCsv: string
    copyOpenssl: string
    copied: string
    noMatch: string
    noOpenssl: string
    officialBadge: string
    officialBadgeTitle: string
    cdnEdge: string
    kindSha256: string
    kindPem: string
    details: (target: string) => string
  }
  status: Record<VerdictStatus, string>
  reason: Record<VerdictReason, (c: CutoffLabels) => string>
  cdnEdgeNote: string
  detail: {
    subject: string
    issuer: string
    sans: string
    serial: string
    sha256: string
    notBefore: string
    notAfter: string
    signature: string
    ocsp: string
    crl: string
    ctHits: string
    ctIssuer: string
    ctSerial: string
    remediation: string
    remediationFor: (brand: string) => string
    opensslTitle: string
    copy: string
    error: string
    none: string
  }
  lab: {
    heading: string
    lead: string
    epochLabel: string
    epochInvalid: string
    preset: string
    now: string
    countLabel: string
    guessLabel: string
    guessExact: string
    caStream: string
    attackerStream: string
    seed: string
    matchAll: (count: number) => string
    matchSome: (matched: number, count: number) => string
    explain: string
    javaTitle: string
    javaNote: string
  }
  incident: {
    casHeading: string
    casLead: string
    colCa: string
    colBrand: string
    colType: string
    colCutoff: string
    cutoffBefore: (label: string) => string
    jprsConservative: (label: string) => string
    timelineHeading: string
    colDate: string
    colEvent: string
    colSource: string
    timeline: TimelineEntry[]
  }
  sources: Record<TimelineSource, string>
  footer: string
  byAuthor: string
  author: {
    writeupEyebrow: string
    writeupTitle: string
    writeupSummary: string
    writeupCta: string
    writeupHref: string
    name: string
    bio: string
    linksLabel: string
    links: {
      blog: string
      portfolio: string
      tools: string
      contributions: string
      github: string
      x: string
    }
    portfolioHref: string
    contributionsHref: string
  }
  sourceLicense: string
}

const ja: Messages = {
  countdownLabel: "強制失効まで",
  countdownStarted: "強制失効 開始済み",
  days: "日",
  langSwitch: "表示言語",
  pagesNav: "ページ",
  github: "GitHub リポジトリ",
  tabs: { check: "チェック", lab: "SHA1PRNG ラボ", incident: "対象 CA と経緯" },
  check: {
    heading: "証明書が 12/19 強制失効の対象か確認する",
    lead: "SECOM Trust Systems / JPRS / NII UPKI の対象 CA が発行した証明書かを、ホスト名、PEM、SHA-256 からまとめて判定します。",
    inputLabel: "確認する対象（ホスト名、URL、SHA-256、PEM）",
    placeholder:
      "example.jp\nhttps://www.example.ac.jp:8443/\n9F:86:D0:81:…（SHA-256 フィンガープリント）\n-----BEGIN CERTIFICATE-----",
    hint: "ホスト名と URL は 1 行に 1 件、最大 30 件。PEM と SHA-256 はブラウザ内で照合し、サーバーへ送信しません。",
    includeCt: "CT ログ (crt.sh) も確認する（CDN やプロキシの背後にあるオリジン証明書向け）",
    insertSample: "実在ホストの例を入力",
    clear: "クリア",
    run: "チェックする",
    running: "確認中…",
    shortcut: "Ctrl / ⌘ + Enter",
    dropped: (count, max) => `ホスト名は ${max} 件までです。超えた ${count} 件は確認していません。`,
    ignoredBlocks: (count) =>
      `証明書以外の PEM ブロック ${count} 件は無視しました（どこにも送信していません）。`,
    emptyInput: "確認する対象を入力してください。",
    resultsLabel: "チェック結果",
    filterLabel: "ステータスで絞り込む",
    all: "すべて",
    exportCsv: "CSV を保存",
    copyOpenssl: "openssl コマンドをコピー",
    copied: "コピーしました",
    noMatch: "このステータスの結果はありません。",
    noOpenssl: "コピーできる openssl コマンドがありません（ホスト名または URL の結果が対象）",
    officialBadge: "TLS.zip 一致",
    officialBadgeTitle: "Bugzilla #2096366 の公式リスト TLS.zip に SHA-256 が完全一致",
    cdnEdge: "CDN エッジ",
    kindSha256: "SHA-256 フィンガープリント照合",
    kindPem: "PEM（ブラウザ内で解析）",
    details: (target) => `${target} の詳細`,
  },
  status: { affected: "要再発行", warning: "要確認", safe: "対象外", error: "エラー" },
  reason: {
    official_list_match: (c) =>
      `SHA-256 フィンガープリントが Bugzilla #2096366 の公式リスト TLS.zip（152,917 件）に完全一致しました。${c.revocation} 以降に強制失効されます。証明書を再発行して差し替えてください。`,
    affected_ca_before_remediation: (c) =>
      `対象の発行 CA が、修正完了（${c.tls}）より前に発行した TLS 証明書です。${c.revocation} 以降の強制失効の対象範囲に入るため、再発行して差し替えてください。`,
    affected_smime_before_remediation: (c) =>
      `対象の S/MIME 発行 CA が、修正完了（${c.smime}）より前に発行した証明書です。強制失効の対象範囲に入るため、再発行して差し替えてください。`,
    jprs_margin_window: (c) =>
      `修正完了（${c.tls}）より後の発行ですが、JPRS の案内は ${c.jprs} までの発行分を対象としています。JPRS の案内で対象かどうかを確認してください。`,
    ct_affected_behind_proxy: (c) =>
      `いま応答している証明書は対象外です。ただし CT ログに、同じホスト名で対象 CA が ${c.tls} より前に発行した有効期限内の証明書があります。CDN やプロキシの背後のオリジンサーバーで使っていないか確認してください。`,
    reissued_after_remediation: (c) =>
      `対象の発行 CA の証明書ですが、修正完了（${c.tls}）より後に発行されているため、強制失効の対象外です。`,
    unaffected_ca: () => "発行 CA が対象の 15 CA に含まれないため、強制失効の対象外です。",
    sha256_not_in_official_list: () =>
      "このフィンガープリントは TLS.zip に含まれていません。TLS.zip は TLS 証明書だけを収録しているため、S/MIME 証明書は PEM を貼り付けて確認してください。",
    probe_error: () => "証明書を取得または解析できなかったため、判定できていません。",
  },
  cdnEdgeNote:
    "応答したのは CDN エッジの証明書です。オリジンサーバーの証明書は判定に含まれていません。CT ログの確認を有効にするか、オリジンの証明書を PEM で貼り付けてください。",
  detail: {
    subject: "Subject CN",
    issuer: "Issuer",
    sans: "SAN",
    serial: "シリアル番号",
    sha256: "SHA-256",
    notBefore: "有効期間の開始",
    notAfter: "有効期間の終了",
    signature: "署名アルゴリズム",
    ocsp: "OCSP",
    crl: "CRL",
    ctHits: "CT ログで見つかった対象証明書",
    ctIssuer: "発行 CA",
    ctSerial: "シリアル番号",
    remediation: "再発行の案内",
    remediationFor: (brand) => `${brand} の案内`,
    opensslTitle: "手元で確認する",
    copy: "コピー",
    error: "エラー内容",
    none: "-",
  },
  lab: {
    heading: "起動時刻だけで決まるシリアル番号を再現する",
    lead: 'Bug #2096366 の原因は、OpenJDK の SecureRandom.getInstance("SHA1PRNG") に起動時刻を種として与えていたことです。種が同じなら、出力されるシリアル番号は誰が計算しても同じになります。',
    epochLabel: "CA の起動時刻（エポックミリ秒）",
    epochInvalid: "0 以上の整数（ミリ秒）を入力してください。",
    preset: "修正時刻 (2026-11-05)",
    now: "現在時刻",
    countLabel: "シリアル番号の数",
    guessLabel: "攻撃者の推測のずれ",
    guessExact: "一致",
    caStream: "CA サーバー",
    attackerStream: "攻撃者（起動時刻を推測）",
    seed: "種",
    matchAll: (count) => `${count} 件すべて一致（127 ビットのシリアル番号を完全に再現）`,
    matchSome: (matched, count) => `${count} 件中 ${matched} 件が一致`,
    explain:
      "推測が 1 ミリ秒ずれるだけで 1 件も一致しません。ただし起動時刻の候補は 1 日あたり 8,640 万通りしかなく、総当たりできます。",
    javaTitle: "Java で検証する",
    javaNote: "上の左側の列と同じ 16 進数が出力されます。",
  },
  incident: {
    casHeading: "対象の発行 CA",
    casLead: "TLS 13 CA と S/MIME 2 CA。表の時刻より前に発行された証明書が強制失効の対象です。",
    colCa: "発行 CA (CN)",
    colBrand: "ブランド",
    colType: "種別",
    colCutoff: "対象となる発行時刻",
    cutoffBefore: (label) => `${label} より前`,
    jprsConservative: (label) => `JPRS の案内では ${label} まで`,
    timelineHeading: "経緯",
    colDate: "日付",
    colEvent: "できごと",
    colSource: "一次情報",
    timeline: [
      {
        date: "2026-10-30",
        event: "シリアル番号の乱数に関する問題が非公開で報告される",
        sources: ["main"],
      },
      {
        date: "2026-11-05",
        event: "発行システムの修正が完了（TLS 19:57 JST、S/MIME 22:00 JST）",
        sources: ["main"],
      },
      { date: "2026-11-23", event: "Bug #2096366 が公開される", sources: ["main"] },
      {
        date: "2026-12-03",
        event: "対象 TLS 証明書 152,917 件のリスト TLS.zip が添付される",
        sources: ["tlsZip"],
      },
      {
        date: "2026-12-11",
        event: "Mozilla が失効を要すると判断し、失効遅延の Bug #2104473 が起票される",
        sources: ["delayed"],
      },
      {
        date: "2026-12-12 / 13",
        event: "SECOM、NII、JPRS が利用者へ再発行を案内",
        sources: ["secom", "nii", "jprs"],
      },
      {
        date: "2026-12-19",
        event: "00:00 JST から強制失効が始まる",
        sources: ["delayed"],
      },
    ],
  },
  sources: {
    main: "Bug #2096366",
    tlsZip: "TLS.zip",
    delayed: "Bug #2104473",
    secom: "SECOM",
    nii: "NII UPKI",
    jprs: "JPRS",
  },
  footer: "照合データ: Bugzilla #2096366 添付の TLS.zip（SHA-256 フィンガープリント 152,917 件）",
  byAuthor: "by conao3",
  author: {
    writeupEyebrow: "技術解説記事",
    writeupTitle:
      "JPRSとセコム証明書の強制失効をまとめて確認できるjprs-secom-revokeをTypeScriptで作った",
    writeupSummary:
      "openssl なしで TLS 1.2 ハンドシェイクを解析する Cloudflare Workers の実装と、OpenJDK SHA1PRNG の再現手順を詳しく解説しています。",
    writeupCta: "記事を読む",
    writeupHref: "https://s.conao3.com/blog/2026/a4d49c",
    name: "山下 直哉 (conao3)",
    bio: "バックエンドと Web 開発を中心に、OSS や開発ツールを制作しています。ほかの公開ツールや技術記事、活動実績はこちらからご覧いただけます。",
    linksLabel: "作者の活動リンク",
    links: {
      blog: "ブログ (Conao3 Notes)",
      portfolio: "ポートフォリオ",
      tools: "公開ツール一覧",
      contributions: "OSS 貢献",
      github: "GitHub",
      x: "X (@conao_3)",
    },
    portfolioHref: "https://s.conao3.com/ja/portfolio/",
    contributionsHref: "https://s.conao3.com/ja/contributions/",
  },
  sourceLicense: "GitHub (Apache-2.0)",
}

const en: Messages = {
  countdownLabel: "Revocation in",
  countdownStarted: "Revocation has started",
  days: "d",
  langSwitch: "Language",
  pagesNav: "Pages",
  github: "GitHub repository",
  tabs: { check: "Checker", lab: "SHA1PRNG Lab", incident: "Affected CAs & Timeline" },
  check: {
    heading: "Check certificates against the Dec 19 forced revocation",
    lead: "Find out in one batch whether certificates were issued by the affected SECOM Trust Systems / JPRS / NII UPKI CAs, from hostnames, PEM or SHA-256.",
    inputLabel: "Targets (hostnames, URLs, SHA-256, PEM)",
    placeholder:
      "example.jp\nhttps://www.example.ac.jp:8443/\n9F:86:D0:81:… (SHA-256 fingerprint)\n-----BEGIN CERTIFICATE-----",
    hint: "One hostname or URL per line, up to 30. PEM and SHA-256 are matched in your browser and never sent to the server.",
    includeCt: "Also check CT logs (crt.sh) for origin certs behind CDN/proxy",
    insertSample: "Insert sample hosts",
    clear: "Clear",
    run: "Check",
    running: "Checking…",
    shortcut: "Ctrl / ⌘ + Enter",
    dropped: (count, max) => `Up to ${max} hostnames per run; ${count} more were not checked.`,
    ignoredBlocks: (count) =>
      `Ignored ${count} PEM block${count === 1 ? "" : "s"} that are not certificates (nothing was sent anywhere).`,
    emptyInput: "Enter something to check.",
    resultsLabel: "Check results",
    filterLabel: "Filter by status",
    all: "All",
    exportCsv: "Export CSV",
    copyOpenssl: "Copy openssl commands",
    copied: "Copied",
    noMatch: "No results with this status.",
    noOpenssl: "No openssl commands available for the current results (hostnames and URLs only)",
    officialBadge: "TLS.zip match",
    officialBadgeTitle:
      "SHA-256 is an exact match in the official TLS.zip list of Bugzilla #2096366",
    cdnEdge: "CDN edge",
    kindSha256: "SHA-256 fingerprint lookup",
    kindPem: "PEM (parsed in your browser)",
    details: (target) => `Details for ${target}`,
  },
  status: { affected: "Affected", warning: "Warning", safe: "Safe", error: "Error" },
  reason: {
    official_list_match: (c) =>
      `The SHA-256 fingerprint is an exact match in TLS.zip, the official list of 152,917 certificates attached to Bugzilla #2096366. It will be revoked from ${c.revocation}. Reissue and replace this certificate.`,
    affected_ca_before_remediation: (c) =>
      `This TLS certificate was issued by an affected CA before the fix was deployed (${c.tls}). It falls within the scope of the forced revocation starting ${c.revocation}. Reissue and replace it.`,
    affected_smime_before_remediation: (c) =>
      `This certificate was issued by an affected S/MIME CA before the fix was deployed (${c.smime}). It falls within the scope of the forced revocation. Reissue and replace it.`,
    jprs_margin_window: (c) =>
      `Issued after the fix (${c.tls}), but the JPRS notice covers certificates issued until ${c.jprs}. Confirm with the JPRS notice whether this one is in scope.`,
    ct_affected_behind_proxy: (c) =>
      `The certificate served right now is not affected. CT logs, however, contain unexpired certificates for this hostname issued by an affected CA before ${c.tls}. Check whether an origin server behind your CDN or proxy still uses one.`,
    reissued_after_remediation: (c) =>
      `Issued by an affected CA, but after the fix was deployed (${c.tls}), so it is outside the forced revocation.`,
    unaffected_ca: () =>
      "The issuing CA is not one of the 15 affected CAs, so this certificate is outside the forced revocation.",
    sha256_not_in_official_list: () =>
      "This fingerprint is not in TLS.zip. TLS.zip only lists TLS certificates, so paste the PEM to check an S/MIME certificate.",
    probe_error: () => "The certificate could not be fetched or parsed, so there is no verdict.",
  },
  cdnEdgeNote:
    "The certificate that answered belongs to a CDN edge. The origin server's certificate is not part of this verdict. Enable the CT log check, or paste the origin certificate as PEM.",
  detail: {
    subject: "Subject CN",
    issuer: "Issuer",
    sans: "SANs",
    serial: "Serial number",
    sha256: "SHA-256",
    notBefore: "Not before",
    notAfter: "Not after",
    signature: "Signature algorithm",
    ocsp: "OCSP",
    crl: "CRL",
    ctHits: "Affected certificates found in CT logs",
    ctIssuer: "Issuing CA",
    ctSerial: "Serial number",
    remediation: "Reissue instructions",
    remediationFor: (brand) => `${brand} notice`,
    opensslTitle: "Verify it yourself",
    copy: "Copy",
    error: "Error",
    none: "-",
  },
  lab: {
    heading: "Reproduce serial numbers that depend only on startup time",
    lead: 'Bug #2096366 comes down to OpenJDK\'s SecureRandom.getInstance("SHA1PRNG") being seeded with the startup time. With the same seed, anyone computes the same serial numbers.',
    epochLabel: "CA startup time (epoch milliseconds)",
    epochInvalid: "Enter a non-negative integer in milliseconds.",
    preset: "Remediation time (2026-11-05)",
    now: "Current Time",
    countLabel: "Serial count",
    guessLabel: "Attacker's guess is off by",
    guessExact: "exact",
    caStream: "CA server",
    attackerStream: "Attacker (guessing the startup time)",
    seed: "seed",
    matchAll: (count) => `All ${count} identical: the 127-bit serial numbers are fully reproduced`,
    matchSome: (matched, count) => `${matched} of ${count} identical`,
    explain:
      "A guess that is off by a single millisecond matches nothing, but a day only has 86.4 million candidate startup times, which is trivial to brute-force.",
    javaTitle: "Verify with Java",
    javaNote: "Prints the same hex values as the left column above.",
  },
  incident: {
    casHeading: "Affected issuing CAs",
    casLead:
      "13 TLS CAs and 2 S/MIME CAs. Certificates issued before the time shown are subject to forced revocation.",
    colCa: "Issuing CA (CN)",
    colBrand: "Brand",
    colType: "Type",
    colCutoff: "In scope if issued",
    cutoffBefore: (label) => `before ${label}`,
    jprsConservative: (label) => `JPRS notice: until ${label}`,
    timelineHeading: "Timeline",
    colDate: "Date",
    colEvent: "Event",
    colSource: "Primary source",
    timeline: [
      {
        date: "2026-10-30",
        event: "The serial number randomness issue is reported confidentially",
        sources: ["main"],
      },
      {
        date: "2026-11-05",
        event: "Issuance systems are fixed (TLS 19:57 JST, S/MIME 22:00 JST)",
        sources: ["main"],
      },
      { date: "2026-11-23", event: "Bug #2096366 becomes public", sources: ["main"] },
      {
        date: "2026-12-03",
        event: "TLS.zip listing 152,917 affected TLS certificates is attached",
        sources: ["tlsZip"],
      },
      {
        date: "2026-12-11",
        event:
          "Mozilla determines revocation is required; delayed-revocation Bug #2104473 is filed",
        sources: ["delayed"],
      },
      {
        date: "2026-12-12 / 13",
        event: "SECOM, NII and JPRS notify subscribers to reissue",
        sources: ["secom", "nii", "jprs"],
      },
      {
        date: "2026-12-19",
        event: "Forced revocation starts at 00:00 JST",
        sources: ["delayed"],
      },
    ],
  },
  sources: {
    main: "Bug #2096366",
    tlsZip: "TLS.zip",
    delayed: "Bug #2104473",
    secom: "SECOM",
    nii: "NII UPKI",
    jprs: "JPRS",
  },
  footer: "Match data: TLS.zip attached to Bugzilla #2096366 (152,917 SHA-256 fingerprints)",
  byAuthor: "by conao3",
  author: {
    writeupEyebrow: "Technical write-up",
    writeupTitle:
      "Building jprs-secom-revoke: a TypeScript batch checker and SHA1PRNG lab for the Dec 19 forced revocation",
    writeupSummary:
      "How the pure TypeScript TLS 1.2 handshake probe works on Cloudflare Workers without openssl, and how OpenJDK SHA1PRNG serial numbers are reproduced.",
    writeupCta: "Read article",
    writeupHref: "https://s.conao3.com/blog/2026/97c448",
    name: "Naoya Yamashita (conao3)",
    bio: "Software engineer building backend services, web apps, and open-source tools. Explore my blog, portfolio, other public tools, and OSS work below.",
    linksLabel: "Author links",
    links: {
      blog: "Blog (Conao3 Notes)",
      portfolio: "Portfolio",
      tools: "Other tools",
      contributions: "OSS contributions",
      github: "GitHub",
      x: "X (@conao_3)",
    },
    portfolioHref: "https://s.conao3.com/en/portfolio/",
    contributionsHref: "https://s.conao3.com/en/contributions/",
  },
  sourceLicense: "GitHub (Apache-2.0)",
}

export const MESSAGES: Record<Lang, Messages> = { ja, en }
