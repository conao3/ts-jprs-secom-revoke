import type { AffectedCertType, VerdictReason, VerdictStatus } from "./core/revocation-rules.ts"
import type { CertificateFileError } from "./ui/certificate-files.ts"
import type { CombinedCategoryKey, ForwardGroupKey } from "./core/survey.ts"

export type Lang = "ja" | "en"

export type CutoffLabels = {
  tls: string
  jprs: string
  smime: string
}

export type TimelineSource = "main" | "tlsZip" | "delayed" | "secom" | "nii" | "jprs"

export type TimelineEntry = {
  date: string
  event: string
  sources: TimelineSource[]
}

export type StatsRowKey = ForwardGroupKey | "tse_total"

export type StatsGroupKey = "listed" | "public" | "univ" | "external"

export type StatsSourceKey =
  | "jpx"
  | "edinet"
  | "wikidata"
  | "localgovjp"
  | "activetk"
  | "crtsh"
  | "tlsZip"

export type StatsMessages = {
  heading: string
  lead: string
  scope: (date: string) => string
  tiles: {
    label: string
    affected: string
    affectedSub: (needing: string) => string
    reissued: string
    reissuedSub: (needing: string) => string
    delta: string
    deltaFirst: string
    deltaSub: (previousDate: string, reissuedDelta: string | null) => string
    publicHosts: string
    publicHostsSub: (resolved: string) => string
  }
  progressHeading: string
  progressLead: string
  compositionCaption: string
  compositionSummary: (
    affected: string,
    reissued: string,
    unreachable: string | null,
    unaffected: string,
  ) => string
  segments: { affected: string; reissued: string; unreachable: string; unaffected: string }
  warningNote: (count: string) => string
  brandCaption: string
  brandSummary: (brand: string, reissued: string, total: string, pct: string) => string
  brandReissued: (reissued: string, total: string) => string
  dailyCaption: string
  dailySummary: (
    date: string,
    affected: string,
    reissued: string,
    unreachable: string | null,
  ) => string
  deadlineLabel: string
  dailyLegendAffected: string
  dailyLegendReissued: string
  dailyLegendServed: string
  dailyLegendUnreachable: string
  dailyLatestAffected: string
  dailyNoteFirst: string
  dailyNoteFilled: (date: string, source: string) => string
  showTable: string
  colDate: string
  colAffected: string
  colReissued: string
  colUnreachable: string
  colRate: string
  ratesHeading: string
  ratesLead: string
  ratesCaption: string
  axisLabel: string
  groups: Record<StatsGroupKey, string>
  rows: Record<StatsRowKey, string>
  extendedLegend: (pct: string, affected: string, reachable: string, total: string) => string
  extendedShort: string
  granularity: Record<"prefecture" | "activetk_gov", (pt: string) => string>
  whereHeading: string
  whereLead: (category: string, hosts: string, orgs: string, perOrg: string) => string
  whereLeadEmpty: string
  colCategory: string
  colOrgs: string
  colHosts: string
  colPerOrg: string
  categories: Record<CombinedCategoryKey, string>
  caHeading: string
  caLead: string
  splitCaption: string
  splitSummary: (parts: string) => string
  colCa: string
  colBrand: string
  colCount: string
  methodHeading: string
  methodLead: (monitored: string, ctCerts: string) => string
  colSource: string
  colUse: string
  colUnit: string
  sources: Record<StatsSourceKey, { name: string; use: string; unit: string }>
  snapshotLink: string
  caveatsHeading: string
  caveats: string[]
}

export type Messages = {
  schedule: { title: string; dec19: string; dec22: string }
  langSwitch: string
  pagesNav: string
  github: string
  tabs: { check: string; stats: string; lab: string; incident: string }
  check: {
    heading: string
    lead: string
    inputLabel: string
    placeholder: string
    hint: string
    dataNote: { before: string; link: string; after: string }
    includeCt: string
    insertSample: string
    addFiles: string
    dropFiles: string
    fileError: (name: string, error: CertificateFileError) => string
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
    ctUnverifiedBadge: string
    kindSha256: string
    kindSha256NotListed: string
    kindPem: string
    details: (target: string) => string
  }
  status: Record<VerdictStatus, string>
  reason: Record<VerdictReason, (c: CutoffLabels, certType?: AffectedCertType | null) => string>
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
    ctUnverified: (error: string) => string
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
  stats: StatsMessages
  sources: Record<TimelineSource, string>
  privacyLabel: string
  privacyHref: string
  adLabel: string
  byAuthor: string
  author: {
    writeupTitle: string
    writeupSummary: string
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
  schedule: {
    title: "JPRS が一部の証明書の失効を延期（12月18日発表）",
    dec19:
      "12月19日には、対象の ACME 対応版がすべて失効します。従来版でも、再発行や更新で新しい証明書が発行済みなら、古い証明書は同日に失効します。",
    dec22:
      "12月22日には、残りの対象証明書が失効します。ただし、人命や重要インフラへの重大な影響を JPRS が確認した場合は、セコムトラストシステムズと協議して失効日を決めます。",
  },
  langSwitch: "表示言語",
  pagesNav: "ページ",
  github: "GitHub リポジトリ",
  tabs: { check: "チェック", stats: "影響統計", lab: "SHA1PRNG ラボ", incident: "対象 CA と経緯" },
  check: {
    heading: "証明書が強制失効の対象か確認する",
    lead: "SECOM Trust Systems / JPRS / NII UPKI の対象 CA が発行した証明書かを、ホスト名、PEM、SHA-256 からまとめて判定します。個々の証明書の失効日は判定できません。",
    inputLabel: "確認する対象",
    placeholder:
      "example.jp\nhttps://www.example.ac.jp:8443/\n9F:86:D0:81:…（SHA-256 フィンガープリント）\n-----BEGIN CERTIFICATE-----",
    hint: "ホスト名と URL は 1 行に 1 件、最大 30 件。PEM と SHA-256 はブラウザ内で照合し、サーバーへ送信しません。証明書ファイル（.pem / .crt / .cer / .txt、1 件 1 MiB まで）は選択またはドラッグ＆ドロップで追加できます。",
    dataNote: {
      before: "",
      link: "Bugzilla #2096366",
      after: " 添付の TLS.zip（SHA-256 フィンガープリント 152,917 件）と照合します。",
    },
    includeCt: "CT ログ (crt.sh) も確認する（CDN やプロキシの背後にあるオリジン証明書向け）",
    insertSample: "実在ホストの例を入力",
    addFiles: "ファイルを追加",
    dropFiles: "ここにドロップして追加",
    fileError: (name, error) =>
      `${name}: ${
        {
          too_many: "一度に追加できるファイルは 20 件までです。",
          too_large: "1 MiB を超えるため読み込みませんでした。",
          unsupported_type: "対応している拡張子は .pem / .crt / .cer / .txt です。",
          no_certificate: "証明書が見つかりませんでした。",
          unreadable: "読み込めませんでした。",
        }[error]
      }`,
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
    ctUnverifiedBadge: "CT 未確認",
    kindSha256: "SHA-256 フィンガープリント照合",
    kindSha256NotListed: "TLS.zip に未収録（発行 CA と発行時刻は未確認）",
    kindPem: "PEM（ブラウザ内で解析）",
    details: (target) => `${target} の詳細`,
  },
  status: { affected: "要再発行", warning: "要確認", safe: "対象外", error: "エラー" },
  reason: {
    official_list_match: () =>
      "SHA-256 フィンガープリントが Bugzilla #2096366 の公式リスト TLS.zip（152,917 件）に完全一致しました。強制失効の対象です。新しい証明書に差し替えてください。",
    affected_ca_before_remediation: (c) =>
      `対象の発行 CA が、修正完了（${c.tls}）より前に発行した TLS 証明書です。強制失効の対象のため、再発行して差し替えてください。`,
    affected_smime_before_remediation: (c) =>
      `対象の S/MIME 発行 CA が、修正完了（${c.smime}）より前に発行した証明書です。強制失効の対象範囲に入るため、再発行して差し替えてください。`,
    affected_expired: () =>
      "強制失効の対象範囲に入る証明書ですが、有効期限がすでに切れています。失効の有無にかかわらず使えないため、使用中であれば新しい証明書に差し替えてください。",
    jprs_margin_window: (c) =>
      `修正完了（${c.tls}）より後の発行ですが、JPRS の案内は ${c.jprs} までの発行分を対象としています。JPRS の案内で対象かどうかを確認してください。`,
    ct_affected_behind_proxy: (c) =>
      `いま応答している証明書は対象外です。ただし CT ログに、同じホスト名で対象 CA が ${c.tls} より前に発行した有効期限内の証明書があります。CDN やプロキシの背後のオリジンサーバーで使っていないか確認してください。`,
    reissued_after_remediation: (c, certType) =>
      `対象の発行 CA の証明書ですが、修正完了（${certType === "S/MIME" ? c.smime : c.tls}）より後に発行されているため、強制失効の対象外です。`,
    unaffected_ca: () => "発行 CA が対象の 15 CA に含まれないため、強制失効の対象外です。",
    sha256_not_in_official_list: () =>
      "このフィンガープリントは TLS.zip に含まれていません。ただし、フィンガープリントだけでは発行 CA、発行時刻、有効期限を確認できず、入力の誤りにも気づけません。TLS.zip は TLS 証明書だけを収録しているため、S/MIME 証明書はここに一致しなくても対象の場合があります。確実に判定するには PEM を貼り付けてください。",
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
    ctUnverified: (error) =>
      `CT ログ (crt.sh) を照会できなかったため、オリジン証明書の有無は未確認です（${error}）。`,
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
        date: "2026-12-18",
        event: "JPRS が一部の従来版証明書の失効延期を発表",
        sources: ["jprs"],
      },
      {
        date: "2026-12-19",
        event:
          "強制失効の開始予定日。JPRS は対象の ACME 対応版すべてと、従来版で新しい証明書が発行済みのものを失効",
        sources: ["delayed", "jprs"],
      },
      {
        date: "2026-12-22",
        event:
          "JPRS は残りの対象証明書のうち、人命や重要インフラへの重大な影響を確認したものを除いて失効させる予定",
        sources: ["jprs"],
      },
    ],
  },
  stats: {
    heading: "強制失効の影響統計",
    lead: "上場企業と公的機関と大学の公式サイトおよび CT ログから逆引きした公開ホストを毎日スキャンし、強制失効の対象証明書を配信中のホスト数と対応の進み具合を集計しています。",
    scope: (date) =>
      `集計統計のみ公開（個別組織とホスト名は非掲載）。最終スキャン: ${date} JST（毎日 00:00 JST 自動更新）`,
    tiles: {
      label: "現在の状況",
      affected: "対象証明書を配信中",
      affectedSub: (needing) => `SECOM 系対象 CA 使用 ${needing} ホスト中`,
      reissued: "対応済み (再発行または移行)",
      reissuedSub: (needing) => `SECOM 系対象 CA 使用 ${needing} ホスト中`,
      delta: "前日からの増減",
      deltaFirst: "初回スキャン",
      deltaSub: (previousDate, reissuedDelta) =>
        reissuedDelta
          ? `${previousDate} 比（対応済み ${reissuedDelta}）`
          : `${previousDate} のスキャンとの差`,
      publicHosts: "公開ホスト",
      publicHostsSub: (resolved) => `対象外と対応済み ${resolved} 件は再スキャン除外`,
    },
    progressHeading: "対応の進み具合",
    progressLead:
      "初回スキャンで接続できた公開ホスト全体の内訳と、ブランドごとの対応率、日ごとの推移です。対象外または対応済みと確認できたホストは翌日以降の再スキャン対象から外し、残りの対象ホストを毎日追跡します。",
    compositionCaption: "公開ホストの内訳",
    compositionSummary: (affected, reissued, unreachable, unaffected) =>
      `対象証明書を配信中 ${affected}、対応済み (再発行または移行) ${reissued}${unreachable === null ? "" : `、接続不可 ${unreachable}`}、初回から対象外の CA ${unaffected}`,
    segments: {
      affected: "対象証明書を配信中",
      reissued: "対応済み (再発行または移行)",
      unreachable: "接続不可",
      unaffected: "初回から対象外の CA",
    },
    warningNote: (count) => `要確認（発行時刻の判定境界）の ${count} ホストは図から除いています。`,
    brandCaption: "ブランド別の対応率",
    brandSummary: (brand, reissued, total, pct) =>
      `${brand}: ${total} ホスト中 ${reissued} ホストが対応済み（${pct}）`,
    brandReissued: (reissued, total) => `対応済み ${reissued} / ${total}`,
    dailyCaption: "日ごとの推移",
    dailySummary: (date, affected, reissued, unreachable) =>
      `${date} 時点で対象証明書を配信中 ${affected} ホスト、対応済み ${reissued} ホスト${unreachable === null ? "" : `、接続不可 ${unreachable} ホスト`}`,
    deadlineLabel: "12/19 失効開始予定",
    dailyLegendAffected: "対象証明書を配信中",
    dailyLegendReissued: "対応済み (再発行または移行)",
    dailyLegendServed: "12/19 以降も対象証明書を配信中",
    dailyLegendUnreachable: "接続不可",
    dailyLatestAffected: "配信中",
    dailyNoteFirst:
      "初回スキャンの結果です。毎日 00:00 JST に再スキャンし、列が 1 本ずつ増えていきます。",
    dailyNoteFilled: (date, source) =>
      `${date} は計測が完了しなかったため、${source} の値を表示しています。`,
    showTable: "表で見る",
    colDate: "日付 (JST)",
    colAffected: "配信中",
    colReissued: "対応済み",
    colUnreachable: "接続不可",
    colRate: "対応率",
    ratesHeading: "母集団ごとの影響率",
    ratesLead:
      "母集団ごとに、接続できた公式サイトのうち対象証明書を配信している割合です。数える単位はグループごとに異なります。",
    ratesCaption: "影響率（接続できた件数に対する割合）",
    axisLabel: "影響率",
    groups: {
      listed: "上場企業（社）",
      public: "公的機関（組織）",
      univ: "大学と研究機関（組織）",
      external: "外部の行政ドメイン一覧（ドメイン、dcc.activetk.jp）",
    },
    rows: {
      tse_prime: "プライム",
      tse_standard: "スタンダード",
      tse_growth: "グロース",
      tse_total: "東証 国内上場 合計",
      central_gov: "中央省庁と関係機関",
      prefecture: "都道府県",
      municipality_other: "その他の .lg.jp 団体",
      municipality: "市区町村",
      university: "大学と研究機関",
      activetk_other: "広域連合など",
      activetk_gov: "中央省庁",
      activetk_pref: "都道府県",
      activetk_muni: "市区町村",
    },
    extendedLegend: (pct, affected, reachable, total) =>
      `白丸はサブドメインと OV ドメインを含めた場合: ${pct}（${affected} / ${reachable} 社、国内上場 ${total} 社中 ${affected} 社）`,
    extendedShort: "サブドメインと OV ドメインを含む",
    granularity: {
      prefecture: (pt) => `1 道府県 = ${pt} pt`,
      activetk_gov: (pt) => `1 ドメイン = ${pt} pt`,
    },
    whereHeading: "影響ホストの分布",
    whereLead: (category, hosts, orgs, perOrg) =>
      `影響ホストが最も集中しているのは${category}で、${orgs} 組織に ${hosts} ホスト（1 組織あたり約 ${perOrg}）あります。`,
    whereLeadEmpty: "現在、対象証明書を配信中のホストはどの区分にも確認されていません。",
    colCategory: "区分",
    colOrgs: "影響組織",
    colHosts: "影響ホスト",
    colPerOrg: "1 組織あたり",
    categories: {
      public_univ: "大学と研究機関",
      ov_other: "その他の組織（OV 証明書）",
      public_local: "地方公共団体",
      public_gov: "中央省庁と関係機関",
      listed: "上場企業",
      group: "上場企業のグループ会社",
    },
    caHeading: "発行 CA 別",
    caLead: "対象証明書を配信中のホストを、証明書を発行した CA ごとに数えています。",
    splitCaption: "ブランド別の内訳",
    splitSummary: (parts) => `対象証明書を配信中のホストのブランド別内訳: ${parts}`,
    colCa: "発行 CA (CN)",
    colBrand: "ブランド",
    colCount: "配信中ホスト",
    methodHeading: "調査方法と注意点",
    methodLead: (monitored, ctCerts) =>
      `CT ログで対象 CA が発行した ${ctCerts} 件の証明書からホスト名を集め、母集団リストと突き合わせた ${monitored} ホストに 443 番ポートで TLS 接続して、配信中の証明書を判定しています。`,
    colSource: "データ源",
    colUse: "用途",
    colUnit: "数える単位",
    sources: {
      jpx: { name: "JPX 上場会社一覧", use: "東証の市場区分と上場企業の母集団", unit: "社" },
      edinet: { name: "EDINET", use: "上場企業の法人番号と英字社名の照合", unit: "社" },
      wikidata: {
        name: "Wikidata",
        use: "上場企業と子会社、省庁、大学の公式サイト URL",
        unit: "組織",
      },
      localgovjp: {
        name: "code4fukui/localgovjp",
        use: "都道府県と市区町村の公式サイト",
        unit: "組織",
      },
      activetk: { name: "dcc.activetk.jp", use: "外部の行政ドメイン一覧", unit: "ドメイン" },
      crtsh: { name: "crt.sh", use: "対象 CA が発行した証明書の CT ログ逆引き", unit: "ホスト" },
      tlsZip: {
        name: "Mozilla Bugzilla #2096366 TLS.zip",
        use: "公式の対象証明書リストとの照合",
        unit: "証明書",
      },
    },
    snapshotLink: "集計データ (survey-snapshots.json)",
    caveatsHeading: "注意点",
    caveats: [
      "初回スキャンで 443 番ポートへ接続できた公開ホストのみを母集団とし、2 日目以降に接続できなかったホストは母集団から外さず「接続不可」として集計し続けます。",
      "一度対象外または対応済みと確認できたホストは翌日以降の再スキャン対象から外し、残りの対象ホストを毎日減らしながら追跡します。「対応済み」には、対象 CA からの再発行と他社 CA への移行の両方を含みます。",
      "対象には CT ログ逆引き由来のホストが多く含まれるため、総数に対する割合は日本のサイト全体での割合ではありません。",
      "CDN の背後にあるオリジンサーバーの証明書は、エッジへの接続では見えません。",
      "個別の組織名とホスト名は意図的に掲載していません。",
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
  privacyLabel: "プライバシーポリシー",
  privacyHref: "https://s.conao3.com/ja/privacy/",
  adLabel: "広告",
  byAuthor: "by conao3",
  author: {
    writeupTitle:
      "JPRSとセコム証明書の強制失効をまとめて確認できるjprs-secom-revokeをTypeScriptで作った",
    writeupSummary:
      "openssl なしで TLS 1.2 ハンドシェイクを解析する Cloudflare Workers の実装と、OpenJDK SHA1PRNG の再現手順を詳しく解説しています。",
    writeupHref: "https://s.conao3.com/blog/2026/a4d49c",
    name: "conao3",
    bio: "バックエンドと Web 開発を中心に、OSS や開発ツールを制作しています。",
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
  schedule: {
    title: "JPRS postponed some revocations (December 18 update)",
    dec19:
      "On December 19 (JST), JPRS will revoke all affected ACME certificates and any affected standard certificates for which it has issued a replacement through reissuance or renewal.",
    dec22:
      "On December 22 (JST), JPRS will revoke the remaining affected certificates unless JPRS confirms a serious risk to human life or critical infrastructure. In those cases, JPRS and SECOM Trust Systems will agree on a date separately.",
  },
  langSwitch: "Language",
  pagesNav: "Pages",
  github: "GitHub repository",
  tabs: {
    check: "Checker",
    stats: "Impact Stats",
    lab: "SHA1PRNG Lab",
    incident: "Affected CAs & Timeline",
  },
  check: {
    heading: "Check whether your certificates are affected",
    lead: "Find out in one batch whether certificates were issued by the affected SECOM Trust Systems / JPRS / NII UPKI CAs, from hostnames, PEM or SHA-256. The checker cannot determine individual revocation dates.",
    inputLabel: "Targets",
    placeholder:
      "example.jp\nhttps://www.example.ac.jp:8443/\n9F:86:D0:81:… (SHA-256 fingerprint)\n-----BEGIN CERTIFICATE-----",
    hint: "One hostname or URL per line, up to 30. PEM and SHA-256 are matched in your browser and never sent to the server. Add certificate files (.pem, .crt, .cer or .txt, up to 1 MiB each) with the file button or by drag and drop.",
    dataNote: {
      before: "Matched against TLS.zip attached to ",
      link: "Bugzilla #2096366",
      after: " (152,917 SHA-256 fingerprints).",
    },
    includeCt: "Also check CT logs (crt.sh) for origin certs behind CDN/proxy",
    insertSample: "Insert sample hosts",
    addFiles: "Add files",
    dropFiles: "Drop files to add them",
    fileError: (name, error) =>
      `${name}: ${
        {
          too_many: "up to 20 files can be added at once.",
          too_large: "not read because it is larger than 1 MiB.",
          unsupported_type: "supported extensions are .pem, .crt, .cer and .txt.",
          no_certificate: "no certificate found.",
          unreadable: "could not be read.",
        }[error]
      }`,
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
    ctUnverifiedBadge: "CT unverified",
    kindSha256: "SHA-256 fingerprint lookup",
    kindSha256NotListed: "Not in TLS.zip (issuing CA and issue date not checked)",
    kindPem: "PEM (parsed in your browser)",
    details: (target) => `Details for ${target}`,
  },
  status: { affected: "Affected", warning: "Warning", safe: "Safe", error: "Error" },
  reason: {
    official_list_match: () =>
      "The SHA-256 fingerprint matches an entry in TLS.zip, the official list of 152,917 certificates attached to Bugzilla #2096366. Replace this affected certificate.",
    affected_ca_before_remediation: (c) =>
      `This TLS certificate was issued by an affected CA before the fix was deployed (${c.tls}). It is subject to forced revocation. Reissue and replace it.`,
    affected_smime_before_remediation: (c) =>
      `This certificate was issued by an affected S/MIME CA before the fix was deployed (${c.smime}). It falls within the scope of the forced revocation. Reissue and replace it.`,
    affected_expired: () =>
      "This certificate falls within the scope of the forced revocation, but it has already expired. It is unusable whether or not it is revoked, so replace it if it is still in use.",
    jprs_margin_window: (c) =>
      `Issued after the fix (${c.tls}), but the JPRS notice covers certificates issued until ${c.jprs}. Confirm with the JPRS notice whether this one is in scope.`,
    ct_affected_behind_proxy: (c) =>
      `The certificate served right now is not affected. CT logs, however, contain unexpired certificates for this hostname issued by an affected CA before ${c.tls}. Check whether an origin server behind your CDN or proxy still uses one.`,
    reissued_after_remediation: (c, certType) =>
      `Issued by an affected CA, but after the fix was deployed (${certType === "S/MIME" ? c.smime : c.tls}), so it is outside the forced revocation.`,
    unaffected_ca: () =>
      "The issuing CA is not one of the 15 affected CAs, so this certificate is outside the forced revocation.",
    sha256_not_in_official_list: () =>
      "This fingerprint is not in TLS.zip. A fingerprint alone does not reveal the issuing CA, issue date or expiry, and a mistyped value looks the same as an unlisted one. TLS.zip only lists TLS certificates, so an S/MIME certificate can be affected without matching. Paste the PEM for a definitive verdict.",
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
    ctUnverified: (error) =>
      `Could not query CT logs (crt.sh), so origin certificates behind a CDN or proxy remain unverified (${error}).`,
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
        date: "2026-12-18",
        event: "JPRS announces a delay for some standard certificates",
        sources: ["jprs"],
      },
      {
        date: "2026-12-19",
        event:
          "Revocations are scheduled to begin. JPRS includes all affected ACME certificates and standard certificates with replacements already issued.",
        sources: ["delayed", "jprs"],
      },
      {
        date: "2026-12-22",
        event:
          "JPRS plans to revoke the remaining affected certificates unless it confirms a serious risk to human life or critical infrastructure.",
        sources: ["jprs"],
      },
    ],
  },
  stats: {
    heading: "Forced revocation impact statistics",
    lead: "A daily scan of official sites for listed companies, public agencies, and universities plus public hosts discovered via CT logs, counting hosts that still serve affected certificates and tracking remediation progress.",
    scope: (date) =>
      `Aggregated statistics only (no individual organizations or hostnames). Last scan: ${date} JST (updated daily at 00:00 JST)`,
    tiles: {
      label: "Current status",
      affected: "Still affected",
      affectedSub: (needing) => `of ${needing} hosts using affected SECOM CAs`,
      reissued: "Resolved (reissued or migrated)",
      reissuedSub: (needing) => `of ${needing} hosts using affected SECOM CAs`,
      delta: "Change since yesterday",
      deltaFirst: "First scan",
      deltaSub: (previousDate, reissuedDelta) =>
        reissuedDelta
          ? `vs ${previousDate} (resolved ${reissuedDelta})`
          : `vs scan on ${previousDate}`,
      publicHosts: "Public hosts",
      publicHostsSub: (resolved) => `${resolved} resolved hosts excluded from rescans`,
    },
    progressHeading: "Remediation progress",
    progressLead:
      "Breakdown of reachable public hosts from the baseline scan, brand remediation rates, and the daily trend. Hosts confirmed safe or resolved are removed from subsequent scans so the remaining queue shrinks each day.",
    compositionCaption: "Public hosts by status",
    compositionSummary: (affected, reissued, unreachable, unaffected) =>
      `Still affected ${affected}, resolved (reissued or migrated) ${reissued}${unreachable === null ? "" : `, unreachable ${unreachable}`}, initially unaffected CA ${unaffected}`,
    segments: {
      affected: "Still affected",
      reissued: "Resolved (reissued or migrated)",
      unreachable: "Unreachable",
      unaffected: "Initially unaffected CA",
    },
    warningNote: (count) =>
      `${count} warning ${count === "1" ? "host" : "hosts"} (issued near the cutoff) ${count === "1" ? "is" : "are"} left out of the chart.`,
    brandCaption: "Resolved hosts by brand",
    brandSummary: (brand, reissued, total, pct) =>
      `${brand}: ${reissued} of ${total} hosts resolved (${pct})`,
    brandReissued: (reissued, total) => `resolved ${reissued} / ${total}`,
    dailyCaption: "Daily trend",
    dailySummary: (date, affected, reissued, unreachable) =>
      `As of ${date}: ${affected} hosts still affected, ${reissued} hosts resolved${unreachable === null ? "" : `, ${unreachable} hosts unreachable`}`,
    deadlineLabel: "Dec 19: scheduled start",
    dailyLegendAffected: "Still affected",
    dailyLegendReissued: "Resolved (reissued or migrated)",
    dailyLegendServed: "Affected certificates served on or after Dec 19",
    dailyLegendUnreachable: "Unreachable",
    dailyLatestAffected: "Affected",
    dailyNoteFirst:
      "This is the first scan. Hosts are rescanned daily at 00:00 JST and one column is added each day.",
    dailyNoteFilled: (date, source) =>
      `The ${date} scan did not complete, so that day shows the ${source} values.`,
    showTable: "Show as table",
    colDate: "Date (JST)",
    colAffected: "Affected",
    colReissued: "Resolved",
    colUnreachable: "Unreachable",
    colRate: "Resolved rate",
    ratesHeading: "Rates by population",
    ratesLead:
      "Share of reachable official sites in each population that serve an affected certificate. The counting unit differs by group.",
    ratesCaption: "Affected rate (share of reachable entries)",
    axisLabel: "Affected rate",
    groups: {
      listed: "Listed companies (companies)",
      public: "Public sector (organizations)",
      univ: "Universities and research (organizations)",
      external: "External administrative domains (domains, dcc.activetk.jp)",
    },
    rows: {
      tse_prime: "Prime",
      tse_standard: "Standard",
      tse_growth: "Growth",
      tse_total: "TSE domestic total",
      central_gov: "Central gov and agencies",
      prefecture: "Prefectures",
      municipality_other: "Other .lg.jp orgs",
      municipality: "Municipalities",
      university: "Universities and research institutes",
      activetk_other: "Wide-area unions and others",
      activetk_gov: "Central agencies",
      activetk_pref: "Prefectures",
      activetk_muni: "Municipalities",
    },
    extendedLegend: (pct, affected, reachable, total) =>
      `Hollow dot includes subdomains and OV domains: ${pct} (${affected} / ${reachable} companies, ${affected} of ${total} domestic listed companies)`,
    extendedShort: "including subdomains and OV domains",
    granularity: {
      prefecture: (pt) => `1 prefecture = ${pt} pt`,
      activetk_gov: (pt) => `1 domain = ${pt} pt`,
    },
    whereHeading: "Where affected hosts are",
    whereLead: (category, hosts, orgs, perOrg) =>
      `${category} hold the largest concentration: ${hosts} hosts across ${orgs} organizations (about ${perOrg} per organization).`,
    whereLeadEmpty: "No affected hosts are currently observed in any category.",
    colCategory: "Category",
    colOrgs: "Affected organizations",
    colHosts: "Affected hosts",
    colPerOrg: "Hosts per organization",
    categories: {
      public_univ: "Universities and research",
      ov_other: "Other organizations (OV certificates)",
      public_local: "Local governments",
      public_gov: "Central government and agencies",
      listed: "Listed companies",
      group: "Group companies of listed firms",
    },
    caHeading: "By issuing CA",
    caLead: "Hosts still serving an affected certificate, counted by the CA that issued it.",
    splitCaption: "Share by brand",
    splitSummary: (parts) => `Still affected hosts by brand: ${parts}`,
    colCa: "Issuing CA (CN)",
    colBrand: "Brand",
    colCount: "Affected hosts",
    methodHeading: "Method and caveats",
    methodLead: (monitored, ctCerts) =>
      `Hostnames are collected from ${ctCerts} certificates issued by the affected CAs in CT logs and matched against the population lists. The resulting ${monitored} hosts are probed over TLS on port 443 to classify the certificate they serve.`,
    colSource: "Source",
    colUse: "Used for",
    colUnit: "Counting unit",
    sources: {
      jpx: {
        name: "JPX listed companies",
        use: "TSE market segments and listed company population",
        unit: "companies",
      },
      edinet: {
        name: "EDINET",
        use: "Corporate numbers and English names of listed companies",
        unit: "companies",
      },
      wikidata: {
        name: "Wikidata",
        use: "Official URLs for listed firms, subsidiaries, agencies, and universities",
        unit: "organizations",
      },
      localgovjp: {
        name: "code4fukui/localgovjp",
        use: "Prefecture and municipality websites",
        unit: "organizations",
      },
      activetk: {
        name: "dcc.activetk.jp",
        use: "External administrative domain list",
        unit: "domains",
      },
      crtsh: {
        name: "crt.sh",
        use: "CT log reverse lookup of certificates from affected CAs",
        unit: "hosts",
      },
      tlsZip: {
        name: "Mozilla Bugzilla #2096366 TLS.zip",
        use: "Match against the official affected list",
        unit: "certificates",
      },
    },
    snapshotLink: "Aggregated data (survey-snapshots.json)",
    caveatsHeading: "Caveats",
    caveats: [
      "Only public hosts reachable on port 443 during the baseline scan enter the population; hosts unreachable on later days remain in the population as unreachable and continue to be rescanned.",
      'Once a host is confirmed safe or resolved, it is removed from future daily scans so the active queue shrinks monotonically. "Resolved" covers both reissuance by an affected CA and migration to another CA.',
      "The baseline includes many CT reverse-lookup hosts, so overall shares are not prevalence across all Japanese sites.",
      "Origin certificates behind a CDN are not visible from an edge probe.",
      "Individual organizations and hostnames are intentionally omitted.",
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
  privacyLabel: "Privacy Policy",
  privacyHref: "https://s.conao3.com/en/privacy/",
  adLabel: "Advertisements",
  byAuthor: "by conao3",
  author: {
    writeupTitle:
      "Building jprs-secom-revoke: a TypeScript batch checker and SHA1PRNG lab for the SECOM and JPRS revocations",
    writeupSummary:
      "How the pure TypeScript TLS 1.2 handshake probe works on Cloudflare Workers without openssl, and how OpenJDK SHA1PRNG serial numbers are reproduced.",
    writeupHref: "https://s.conao3.com/blog/2026/97c448",
    name: "conao3",
    bio: "Software engineer building backend services, web apps, and open-source tools.",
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
