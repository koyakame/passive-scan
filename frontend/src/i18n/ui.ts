/**
 * UI copy catalogue for the T0 frontend (`ja` / `en` / `zh-HK`).
 *
 * Scope contract — this file owns only the chrome the API cannot provide:
 *
 * - Shell: site tagline, meta descriptions, navigation, footer disclaimers.
 * - Vocabulary the origin never renders: `PASS` / `NA` status labels (the rule
 *   dictionary wrapper only carries `FAIL` / `WARN`), grade meanings, form and
 *   progress copy, and the `error_code` -> message map of `/api/scan`.
 * - Per-check remediation text (`RenderedItem`), role labels and cap
 *   explanations are **not** duplicated here: they are served by the origin in
 *   `result.rendered`, so the trilingual YAML dictionary stays the single
 *   source of truth (architecture §8.2).
 *
 * Locale routing — the site is fully prerendered (`output: "static"`, the BFF
 * lives in `functions/`), so a locale cannot be chosen per request. Every page
 * therefore exists once per locale with a path prefix: `/` (en), `/zh-HK`,
 * `/ja`. `localePath()` / `localeFromPath()` / `stripLocale()` are the only
 * helpers pages and `BaseLayout.astro` need to build canonical URLs, hreflang
 * links and the language selector. `functions/_middleware.ts` canonicalises
 * `/en/*` to `/` and resolves the optional `?lang=` override.
 *
 * `LOCALES` is ordered as the language selector renders (default first).
 */

export const LOCALES = ["en", "zh-HK", "ja"] as const;
export type Locale = (typeof LOCALES)[number];

/** English is the site default and the unprefixed route. */
export const DEFAULT_LOCALE: Locale = "en";

/** Endonym of each locale, used by the language switcher (never translated). */
export const LOCALE_LABELS: Readonly<Record<Locale, string>> = {
  ja: "日本語",
  en: "English",
  "zh-HK": "繁體中文（香港）",
};

/** Open Graph locale tags for `<meta property="og:locale">`. */
export const OG_LOCALES: Readonly<Record<Locale, string>> = {
  ja: "ja_JP",
  en: "en_US",
  "zh-HK": "zh_HK",
};

export function isLocale(value: unknown): value is Locale {
  return typeof value === "string" && (LOCALES as readonly string[]).includes(value);
}

/** Lenient locale resolution: empty/unknown input falls back to the default. */
export function resolveLocale(value: string | null | undefined): Locale {
  const candidate = (value ?? "").trim();
  return isLocale(candidate) ? candidate : DEFAULT_LOCALE;
}

const LOCALE_PREFIX = /^\/(?:ja|en|zh-HK)(?=\/|$)/;

/** Locale encoded in a pathname prefix; the default locale when unprefixed. */
export function localeFromPath(pathname: string): Locale {
  const match = /^\/(ja|en|zh-HK)(?=\/|$)/.exec(pathname);
  const tag = match?.[1];
  return isLocale(tag) ? tag : DEFAULT_LOCALE;
}

/** Locale-neutral, leading-slash path without the `ja` / `en` / `zh-HK` prefix. */
export function stripLocale(pathname: string): string {
  const withoutPrefix = pathname.replace(LOCALE_PREFIX, "");
  const withLeadingSlash = withoutPrefix.startsWith("/") ? withoutPrefix : `/${withoutPrefix}`;
  const trimmed = withLeadingSlash.replace(/\/+$/, "");
  return trimmed === "" ? "/" : trimmed;
}

/**
 * Canonical, trailing-slash URL path for `path` in `locale`
 * (`("/privacy", "ja")` -> `/ja/privacy/`, `("/privacy", "en")` ->
 * `/privacy/`), matching Astro's `directory` build format so canonicals never
 * redirect.
 */
export function localePath(path: string, locale: Locale): string {
  const neutral = stripLocale(path.startsWith("/") ? path : `/${path}`);
  const suffix = neutral === "/" ? "/" : `${neutral}/`;
  return locale === DEFAULT_LOCALE ? suffix : `/${locale}${suffix}`;
}

/** One heading plus its body blocks inside a legal page. */
export interface LegalSection {
  heading: string;
  paragraphs: string[];
  /** Optional bullet list, rendered after `paragraphs`. */
  items?: string[];
}

/** One fully translated legal document (`privacy` / `terms`). */
export interface LegalDocument {
  title: string;
  description: string;
  lead: string;
  sections: LegalSection[];
}

/**
 * Legal page copy. `updated` is the ISO date of the last editorial revision and
 * is shared by every locale; the label and the rendered date are localized by
 * `LegalArticle.astro`.
 */
export interface LegalCopy {
  updated: string;
  updatedLabel: string;
  privacy: LegalDocument;
  terms: LegalDocument;
}

/**
 * The `ja` block is the schema: every other locale is typed as `typeof ja`, so a
 * missing or misspelt key is a compile error instead of a silent fallback.
 */
const ja = {
  site: {
    name: "Passive Scan",
    tagline: "ドメイン名だけで、外部から見えている設定を診断。",
    description:
      "ドメイン名を入力するだけで、DNS・メール認証・HTTPS ヘッダ・証明書など 20 項目の外部公開設定を受動的に診断します。無料のクイック診断（T0）で、スコア・グレード・重大な問題トップ 3 を確認できます。",
    tierNote: "T0 無料クイック診断・結果は 24 時間キャッシュされます。",
  },
  nav: {
    label: "メインメニュー",
    home: "診断",
    privacy: "プライバシー",
    terms: "利用規約",
    skipToContent: "本文へ移動",
    language: "言語",
    switchTo: (label: string) => `${label} に切り替える`,
  },
  footer: {
    legalLabel: "法的情報",
    scanNote:
      "パッシブ診断のみを実行します。ポートスキャン、総当たり、攻撃的な検査は行いません。",
    disclaimer:
      "本サービスは外部から観測できる設定の要約であり、脆弱性診断・ペネトレーションテストではありません。",
    copyright: (year: number) => `© ${year} Passive Scan`,
  },
  home: {
    title: "無料クイック診断",
    description:
      "20 項目の外部公開設定を、ドメイン名だけで無料診断。スコア・グレード・重大な問題トップ 3 を表示します。",
    heroHeading: "ドメイン名だけで、外部から見える設定を診断",
    heroLead:
      "DNS、メール認証（SPF・DMARC・DKIM）、HTTPS ヘッダ、証明書、CT ログなど 20 項目をパッシブに確認します。登録は不要です。",
    facts: [
      "20 項目を自動チェック（合計 100 点）",
      "登録不要・送信するのはドメイン名のみ",
      "結果は 24 時間キャッシュ",
      "パッシブ診断のみ・攻撃的な検査なし",
    ],
    privacyNote: "送信するのはドメイン名だけです。個人情報や認証情報は収集しません。",
  },
  form: {
    legend: "診断するドメイン",
    domainLabel: "ドメイン名",
    domainPlaceholder: "example.com",
    domainHint: "https:// やパスは不要です。例: example.com",
    submit: "無料で診断する",
    submitting: "送信しています…",
    turnstileLabel: "ボット対策の確認",
    turnstileLoading: "確認ウィジェットを読み込んでいます…",
    turnstileNote: "スパム対策のため Cloudflare Turnstile を使用しています。",
    turnstileBypassNote: "ローカル開発中のため、ボット確認はスキップされています。",
    turnstileError:
      "確認ウィジェットを読み込めませんでした。ページを再読み込みしてから再試行してください。",
  },
  validation: {
    domainRequired: "ドメイン名を入力してください。",
    domainInvalid:
      "example.com のようなホスト名を入力してください（スキーム、パス、IP アドレスは使用できません）。",
  },
  progress: {
    heading: "診断を実行しています",
    queued: "順番待ちです。まもなく開始します。",
    running: "外部から観測できる設定を確認しています。",
    elapsed: (seconds: number) => `経過時間 ${seconds} 秒`,
    slowNote:
      "通常は 30 秒ほどで完了します。60 秒を超えても完了しない場合は再試行してください。",
    timeout: "診断がタイムアウトしました。時間をおいて再試行してください。",
    retry: "再試行する",
  },
  result: {
    heading: (domain: string) => `${domain} の診断結果`,
    scoreLabel: "総合スコア",
    gradeLabel: "グレード",
    rawScoreLabel: "キャップ適用前スコア",
    cappedNote: "スコア上限が適用されています。理由は以下のとおりです。",
    scannedAtLabel: "診断日時",
    cachedNote: (hours: number) => `${hours} 時間キャッシュされた結果を表示しています。`,
    categories: {
      mail: "メール",
      web: "Web",
      domain: "ドメイン・証明書",
    },
    categoryPoints: (earned: number, max: number) => `${earned} / ${max} 点`,
    issuesHeading: "重大な問題（トップ 3）",
    issuesEmpty: "重大な問題は検出されませんでした。",
    issuesHint:
      "各項目は担当（ドメイン・メール管理会社、Web 制作会社、社内運用）ごとの修復手順として整理されています。",
    checksHeading: "20 項目のチェック結果",
    columns: {
      check: "チェック",
      status: "判定",
      points: "配点",
    },
    maskedNote: "無料診断（T0）では、エビデンス全文と技術的な修復手順は非表示です。",
    upgradeNote:
      "T1 フルレポートでは、エビデンス全文・3 言語の修復手順・確認手順・PDF を提供します。保存済みの診断結果を再利用するため、再診断は不要です。",
    reportCta: {
      heading: "エビデンス全文と修復手順を確認する",
      sealedTitle: "T1 レポートで公開",
      sealedHint:
        "項目名・エビデンス全文・技術的な修復手順は T1 フルレポートで公開されます。",
      sample: "サンプルレポートを見る",
      unlock: "この診断のフルレポートを開く",
      unlockHint: "購入時に発行される解除リンクから開いてください。",
    },
    effortNote: (minutes: number) => `想定作業時間 合計 ${minutes} 分`,
    passedHeading: "既に適合している項目",
    passedHint: "対象ドメインで実際に観測できた設定のうち、代表的なものを表示しています。",
    evidenceLabel: "観測値",
    snapshot: {
      heading: "ドメイン環境スナップショット",
      mailProvider: "メール提供元",
      dnsEdge: "DNS / CDN エッジ",
      tlsCertificate: "SSL/TLS 証明書",
      daysRemaining: (days: number) => `残り ${days} 日`,
    },
    evidenceLabels: {
      dmarc_record: "DMARC レコード",
      spf_record: "SPF レコード",
      dns_record: "DNS レコード",
      mx_record: "MX レコード",
      redirect: "リダイレクト",
      certificate: "証明書",
      tls_protocol: "TLS",
      header_present: "設定済みヘッダー",
      header_missing: "未設定ヘッダー",
      cookie: "Cookie",
      probe: "観測",
      ct_log: "CT ログ",
      ct_names: "CT ログのホスト名",
      rdap: "RDAP",
      caa_record: "CAA レコード",
      dnssec_status: "DNSSEC",
      verification_record: "所有権確認",
      trust_file: "判定理由",
      dkim_delegation: "DKIM 委任先",
    },
    checkLabels: {
      MAIL_SPF_EXISTS: "SPF レコード",
      MAIL_SPF_SYNTAX_POLICY: "SPF ポリシー",
      MAIL_DMARC_EXISTS: "DMARC レコード",
      MAIL_DMARC_POLICY: "DMARC ポリシー",
      MAIL_DKIM_CONFIG: "DKIM 設定",
      MAIL_MX_HYGIENE: "MX 設定",
      MAIL_MTA_STS_TLS: "MTA-STS",
      WEB_HTTPS_REDIRECT: "HTTPS リダイレクト",
      WEB_TLS_CERT_VALIDITY: "証明書の有効性",
      WEB_TLS_PROTOCOL: "TLS バージョン",
      WEB_HEADER_HSTS: "HSTS",
      WEB_HEADER_CLICKJACK_MIME: "クリックジャッキング / MIME 対策",
      WEB_HEADER_CSP: "CSP",
      WEB_COOKIE_FLAGS: "Cookie 属性",
      WEB_INFO_LEAK_HEADERS: "サーバー情報の露出",
      DOM_CT_SUBDOMAIN_HYGIENE: "CT ログ",
      DOM_RDAP_EXPIRY_LOCK: "ドメイン有効期限",
      DOM_CAA_RECORD: "CAA",
      DOM_DNSSEC_STATUS: "DNSSEC",
      DOM_PUBLIC_TRUST_FILES: "公開検証ファイル",
    },
  },
  report: {
    title: "T1 フルレポート",
    description:
      "エビデンス全文・技術的な修復手順・確認手順・担当別の作業指示を含む T1 フルレポートです。",
    heading: (domain: string) => `${domain} の T1 フルレポート`,
    lead: "保存済みの診断結果を T1 表示で再構成しています。再診断は行いません。",
    sampleBadge: "公開サンプル（example.com の固定データ）",
    loading: "レポートを読み込んでいます…",
    lockedHeading: "このレポートはロックされています",
    findingsHeading: "検出項目と修復手順",
    findingsEmpty: "対応が必要な項目はありません。",
    evidenceHeading: "エビデンス全文",
    technicalSpecLabel: "技術的な修復手順",
    verificationLabel: "確認手順",
    emailsHeading: "担当別の作業指示",
    emailSubjectLabel: "件名",
    emailItemsLabel: (count: number) => `${count} 件の項目`,
    checksHeading: "20 項目の判定",
    effortLabel: (minutes: number) => `想定作業時間 合計 ${minutes} 分`,
    print: "印刷 / PDF 保存",
    backToScan: "無料診断に戻る",
  },
  status: {
    PASS: "適合",
    WARN: "推奨改善",
    FAIL: "要対応",
    NA: "判定不能",
  },
  grade: {
    A: "優良。現状維持を推奨します。",
    B: "良好。軽微な改善余地があります。",
    C: "要改善。複数の推奨設定が未適用です。",
    D: "危険。早急な対応が必要です。",
    F: "重大。主要な防御が欠落しています。",
  },
  errors: {
    generic: "予期しないエラーが発生しました。時間をおいて再試行してください。",
    reference: (code: string) => `エラーコード: ${code}`,
    codes: {
      INVALID_REQUEST:
        "リクエストの形式が正しくありません。ページを再読み込みしてやり直してください。",
      INVALID_DOMAIN:
        "ドメイン名の形式が正しくありません。example.com のように入力してください。",
      INVALID_LOCALE:
        "この言語には対応していません。日本語・English・繁體中文（香港）から選択してください。",
      INVALID_JOB_ID: "診断 ID が正しくありません。最初から診断し直してください。",
      TURNSTILE_FAILED:
        "ボット対策の確認に失敗しました。ページを再読み込みして再試行してください。",
      ORIGIN_NOT_CONFIGURED:
        "診断サービスがまだ設定されていません。しばらくしてから再度お試しください。",
      ORIGIN_UNAVAILABLE: "診断サービスに接続できませんでした。時間をおいて再試行してください。",
      ORIGIN_UNAUTHORIZED:
        "診断サービスの認証でエラーが発生しました。時間をおいて再試行してください。",
      SCAN_QUEUE_FAILED: "診断を開始できませんでした。時間をおいて再試行してください。",
      SCAN_LOOKUP_FAILED: "診断結果を取得できませんでした。時間をおいて再試行してください。",
      RATE_LIMITED:
        "短時間に多くの診断が実行されました。しばらく時間をおいてから再度お試しください。",
      METHOD_NOT_ALLOWED: "この操作には対応していません。ページを再読み込みしてください。",
      REPORT_LOCKED:
        "このレポートはまだ解除されていません。購入時に発行された解除リンクから開いてください。",
      REPORT_NOT_FOUND:
        "この診断結果は保存されていません。24 時間のキャッシュ期限が切れた可能性があります。",
      INVALID_REPORT_ID: "レポート ID が正しくありません。解除リンクを確認してください。",
    },
  },
  legal: {
    updated: "2026-12-01",
    updatedLabel: "最終更新日",
    privacy: {
      title: "プライバシーポリシー",
      description:
        "Passive Scan が扱う情報、利用目的、保存期間、第三者サービスについてまとめています。",
      lead:
        "Passive Scan（以下「本サービス」）は、外部から観測できる設定を診断するために必要な最小限の情報だけを取り扱います。",
      sections: [
        {
          heading: "取得する情報",
          paragraphs: [
            "利用者から受け取るのは、診断対象として入力されたドメイン名だけです。氏名・メールアドレス・アカウント情報は取得しません。",
            "アクセス時に Cloudflare が接続元 IP アドレスやユーザーエージェントを処理します。IP アドレスは、ボット対策（Cloudflare Turnstile）の検証と、診断の開始回数を制限するレート制限にのみ使用します。",
            "レート制限では、接続元 IP アドレスと 1 時間単位の時刻を組み合わせたハッシュ値だけを Cloudflare KV に保存します。ハッシュ値から元の IP アドレスを復元することはできず、保存期間は最大 1 時間です。IP アドレスそのものは保存しません。",
          ],
        },
        {
          heading: "利用目的",
          paragraphs: [],
          items: [
            "入力されたドメイン名の外部公開設定を診断し、結果を表示するため",
            "自動化されたアクセスやスパムを防ぐため",
            "障害対応および不正利用の調査に必要な最小限の記録のため",
          ],
        },
        {
          heading: "保存期間",
          paragraphs: [
            "診断結果はドメイン名と言語をキーとして 24 時間キャッシュし、有効期限の経過後に自動的に削除されます。",
            "レート制限用のハッシュ値は 1 時間の固定ウィンドウが終了すると自動的に失効します。",
            "本サービスはアカウント制ではなく、診断履歴を利用者ごとに紐付けて保存しません。",
          ],
        },
        {
          heading: "第三者サービス",
          paragraphs: [
            "配信・キャッシュ・ボット対策として Cloudflare（Pages、KV、Turnstile）を利用しています。",
            "診断では DNS、証明書透明度ログ（crt.sh）、RDAP などの公開情報を照会します。照会先へ送信されるのは診断対象のドメイン名のみです。",
          ],
        },
        {
          heading: "Cookie とアクセス解析",
          paragraphs: [
            "広告・追跡目的の Cookie やアクセス解析タグは使用しません。Turnstile は検証のために Cookie を設定する場合があります（取り扱いは Cloudflare のポリシーに従います）。",
          ],
        },
        {
          heading: "受動的な診断に限定",
          paragraphs: [
            "本サービスは公開情報を受動的に取得するのみで、ポートスキャン、総当たり、エクスプロイトの送信などの能動的な検査は行いません。",
          ],
        },
        {
          heading: "開示・訂正・削除",
          paragraphs: [
            "本サービスはアカウント情報やメールアドレスを保持せず、個人を特定できる形の記録も保持しません。レート制限用のハッシュ値は元の IP アドレスに復元できず、最大 1 時間で自動的に削除されます。キャッシュは 24 時間の経過により自動的に削除されます。",
          ],
        },
        {
          heading: "本ポリシーの変更",
          paragraphs: [
            "必要に応じて本ポリシーを変更することがあります。変更後の内容は本ページに掲載した時点から適用されます。",
          ],
        },
      ],
    },
    terms: {
      title: "利用規約",
      description:
        "Passive Scan の無料クイック診断を利用する際の条件、禁止事項、免責事項を定めています。",
      lead:
        "本利用規約（以下「本規約」）は、Passive Scan（以下「本サービス」）の利用条件を定めるものです。本サービスを利用した時点で、本規約に同意したものとみなします。",
      sections: [
        {
          heading: "適用",
          paragraphs: ["本規約は、本サービスのすべての利用者に適用されます。"],
        },
        {
          heading: "サービスの内容",
          paragraphs: [
            "本サービスは、入力されたドメイン名について、外部から観測できる設定を 20 項目・100 点満点で受動的に診断し、スコア・グレード・重大な問題トップ 3 を無料で表示します（T0 無料クイック診断）。",
            "診断結果は 24 時間キャッシュされ、同じドメイン・同じ言語の再診断では保存済みの結果を表示することがあります。",
          ],
        },
        {
          heading: "診断対象のドメイン",
          paragraphs: [
            "利用者は、自らが管理するドメイン、または診断について正当な権限を得ているドメインのみを診断対象とすることができます。",
          ],
        },
        {
          heading: "禁止事項",
          paragraphs: [],
          items: [
            "第三者のドメインを偵察・攻撃・脅迫の目的で診断する行為",
            "本サービスの運営を妨げる行為、過度な負荷をかける行為、自動化された大量アクセス",
            "ボット対策（Cloudflare Turnstile）その他の保護機構を回避する行為",
            "診断結果を、運営者の許可なく再販・転載・加工して第三者に提供する行為",
            "その他、法令または公序良俗に違反する行為",
          ],
        },
        {
          heading: "免責事項",
          paragraphs: [
            "本サービスは現状有姿で提供されます。診断結果は外部から観測できる設定の要約であり、脆弱性診断・ペネトレーションテストではありません。",
            "運営者は、診断結果の完全性・正確性・特定目的への適合性、および外部サービスの停止や仕様変更による判定不能（NA）について保証しません。",
          ],
        },
        {
          heading: "責任の制限",
          paragraphs: [
            "運営者の故意または重大な過失による場合を除き、運営者は、本サービスの利用または利用不能から生じた間接損害・逸失利益について責任を負いません。T0 無料クイック診断は無償で提供されます。",
          ],
        },
        {
          heading: "サービスの変更・停止",
          paragraphs: [
            "運営者は、事前の通知なく本サービスの内容を変更し、または提供を停止・終了することがあります。",
          ],
        },
        {
          heading: "知的財産",
          paragraphs: [
            "本サービスを構成する文章・デザイン・プログラム・診断ロジックの権利は、運営者または正当な権利者に帰属します。",
          ],
        },
        {
          heading: "準拠法・管轄",
          paragraphs: [
            "本規約は日本法に準拠します。本サービスに関して紛争が生じた場合は、運営者の所在地を管轄する裁判所を第一審の専属的合意管轄裁判所とします。",
          ],
        },
        {
          heading: "本規約の変更",
          paragraphs: [
            "運営者は、必要に応じて本規約を変更することがあります。変更後の内容は本ページに掲載した時点から適用されます。",
          ],
        },
      ],
    },
  },
};

/** Shape derived from the `ja` block; `en` / `zh-HK` must match it key for key. */
export type UiStrings = typeof ja;

const en: UiStrings = {
  site: {
    name: "Passive Scan",
    tagline: "See what the internet can already observe about your domain.",
    description:
      "Enter a domain name to passively audit 20 publicly observable settings — DNS, email authentication, HTTPS headers and certificates. The free quick scan (T0) returns a score, a grade and the top three critical issues.",
    tierNote: "T0 free quick scan · results cached for 24 hours.",
  },
  nav: {
    label: "Main menu",
    home: "Scan",
    privacy: "Privacy",
    terms: "Terms",
    skipToContent: "Skip to content",
    language: "Language",
    switchTo: (label: string) => `Switch to ${label}`,
  },
  footer: {
    legalLabel: "Legal",
    scanNote:
      "Passive checks only — no port scanning, brute force or intrusive probing.",
    disclaimer:
      "This service summarises externally observable configuration; it is not a vulnerability assessment or a penetration test.",
    copyright: (year: number) => `© ${year} Passive Scan`,
  },
  home: {
    title: "Free quick scan",
    description:
      "Audit 20 publicly observable settings for free with nothing but a domain name. Get a score, a grade and the top three critical issues.",
    heroHeading: "See the settings the internet can already observe",
    heroLead:
      "We passively check 20 items: DNS, email authentication (SPF, DMARC, DKIM), HTTPS headers, certificates and certificate transparency logs. No account required.",
    facts: [
      "20 checks scored out of 100",
      "No sign-up — only the domain name is sent",
      "Results cached for 24 hours",
      "Passive checks only, never intrusive probing",
    ],
    privacyNote:
      "The only thing we send is the domain name. No personal data and no credentials are collected.",
  },
  form: {
    legend: "Domain to scan",
    domainLabel: "Domain name",
    domainPlaceholder: "example.com",
    domainHint: "No https:// or path needed — just the hostname.",
    submit: "Run the free scan",
    submitting: "Submitting…",
    turnstileLabel: "Bot protection check",
    turnstileLoading: "Loading the verification widget…",
    turnstileNote: "Cloudflare Turnstile blocks automated abuse.",
    turnstileBypassNote: "Bot verification is skipped while running locally.",
    turnstileError:
      "The verification widget could not be loaded. Reload the page and try again.",
  },
  validation: {
    domainRequired: "Enter a domain name.",
    domainInvalid: "Enter a hostname such as example.com (no scheme, path or IP address).",
  },
  progress: {
    heading: "Running the scan",
    queued: "Queued — the scan starts shortly.",
    running: "Checking the settings that are publicly observable.",
    elapsed: (seconds: number) => `${seconds}s elapsed`,
    slowNote:
      "A scan usually finishes in about 30 seconds. If it runs past 60 seconds, please try again.",
    timeout: "The scan timed out. Please try again in a moment.",
    retry: "Try again",
  },
  result: {
    heading: (domain: string) => `Scan result for ${domain}`,
    scoreLabel: "Total score",
    gradeLabel: "Grade",
    rawScoreLabel: "Score before caps",
    cappedNote: "A score cap applies. The reasons are listed below.",
    scannedAtLabel: "Scanned at",
    cachedNote: (hours: number) => `Showing a result cached for ${hours} hours.`,
    categories: {
      mail: "Email",
      web: "Web",
      domain: "Domain & certificate",
    },
    categoryPoints: (earned: number, max: number) => `${earned} / ${max} pts`,
    issuesHeading: "Top 3 critical issues",
    issuesEmpty: "No critical issue was found.",
    issuesHint:
      "Each item is grouped into remediation steps for its owner (DNS & mail administrator, web vendor, internal operations).",
    checksHeading: "Results for all 20 checks",
    columns: {
      check: "Check",
      status: "Status",
      points: "Points",
    },
    maskedNote:
      "The free report (T0) hides the full evidence and the technical remediation steps.",
    upgradeNote:
      "The T1 full report adds the complete evidence, trilingual remediation and verification steps, and a PDF. It reuses the stored scan, so no rescan is needed.",
    reportCta: {
      heading: "See the full evidence and remediation steps",
      sealedTitle: "Unlocked in the T1 report",
      sealedHint:
        "Check names, full evidence and technical remediation are published in the T1 full report.",
      sample: "See a sample report",
      unlock: "Open the full report for this scan",
      unlockHint: "Open it from the unlock link issued with your purchase.",
    },
    effortNote: (minutes: number) => `Estimated effort ${minutes} minutes in total`,
    passedHeading: "Checks this domain already passes",
    passedHint: "A representative sample of the settings actually observed on the target domain.",
    evidenceLabel: "Observed",
    snapshot: {
      heading: "Domain environment snapshot",
      mailProvider: "Mail provider",
      dnsEdge: "DNS / CDN edge",
      tlsCertificate: "SSL/TLS certificate",
      daysRemaining: (days: number) => `${days} days left`,
    },
    evidenceLabels: {
      dmarc_record: "DMARC record",
      spf_record: "SPF record",
      dns_record: "DNS record",
      mx_record: "MX record",
      redirect: "Redirect",
      certificate: "Certificate",
      tls_protocol: "TLS",
      header_present: "Present header",
      header_missing: "Missing header",
      cookie: "Cookie",
      probe: "Probe",
      ct_log: "CT logs",
      ct_names: "CT host names",
      rdap: "RDAP",
      caa_record: "CAA record",
      dnssec_status: "DNSSEC",
      verification_record: "Verification record",
      trust_file: "Assessment",
      dkim_delegation: "DKIM delegation",
    },
    checkLabels: {
      MAIL_SPF_EXISTS: "SPF record",
      MAIL_SPF_SYNTAX_POLICY: "SPF policy",
      MAIL_DMARC_EXISTS: "DMARC record",
      MAIL_DMARC_POLICY: "DMARC policy",
      MAIL_DKIM_CONFIG: "DKIM configuration",
      MAIL_MX_HYGIENE: "MX records",
      MAIL_MTA_STS_TLS: "MTA-STS",
      WEB_HTTPS_REDIRECT: "HTTPS redirect",
      WEB_TLS_CERT_VALIDITY: "Certificate validity",
      WEB_TLS_PROTOCOL: "TLS version",
      WEB_HEADER_HSTS: "HSTS",
      WEB_HEADER_CLICKJACK_MIME: "Clickjacking & MIME",
      WEB_HEADER_CSP: "CSP",
      WEB_COOKIE_FLAGS: "Cookie flags",
      WEB_INFO_LEAK_HEADERS: "Server banner",
      DOM_CT_SUBDOMAIN_HYGIENE: "CT logs",
      DOM_RDAP_EXPIRY_LOCK: "Domain expiry",
      DOM_CAA_RECORD: "CAA",
      DOM_DNSSEC_STATUS: "DNSSEC",
      DOM_PUBLIC_TRUST_FILES: "Public trust files",
    },
  },
  report: {
    title: "T1 full report",
    description:
      "The T1 full report: complete evidence, technical remediation, verification steps and instructions grouped by owner.",
    heading: (domain: string) => `T1 full report for ${domain}`,
    lead: "Rebuilt from the stored scan in the T1 presentation — no rescan is performed.",
    sampleBadge: "Public sample (fixed example.com data)",
    loading: "Loading the report…",
    lockedHeading: "This report is locked",
    findingsHeading: "Findings and remediation",
    findingsEmpty: "No item needs action.",
    evidenceHeading: "Full evidence",
    technicalSpecLabel: "Technical fix",
    verificationLabel: "How to verify",
    emailsHeading: "Instructions by owner",
    emailSubjectLabel: "Subject",
    emailItemsLabel: (count: number) => `${count} items`,
    checksHeading: "Result for all 20 checks",
    effortLabel: (minutes: number) => `Estimated effort ${minutes} minutes in total`,
    print: "Print / save as PDF",
    backToScan: "Back to the free scan",
  },
  status: {
    PASS: "Pass",
    WARN: "Recommended",
    FAIL: "Action required",
    NA: "Not assessed",
  },
  grade: {
    A: "Strong. Keep the current configuration.",
    B: "Good. Minor improvements available.",
    C: "Needs work. Several recommended settings are missing.",
    D: "At risk. Prompt action is required.",
    F: "Critical. Primary controls are missing.",
  },
  errors: {
    generic: "Something went wrong. Please try again in a moment.",
    reference: (code: string) => `Error code: ${code}`,
    codes: {
      INVALID_REQUEST: "The request was malformed. Reload the page and try again.",
      INVALID_DOMAIN: "That domain name is not valid. Enter a hostname such as example.com.",
      INVALID_LOCALE:
        "This language is not supported. Choose 日本語, English or 繁體中文（香港）.",
      INVALID_JOB_ID: "That scan id is not valid. Please start a new scan.",
      TURNSTILE_FAILED:
        "The bot protection check failed. Reload the page and try again.",
      ORIGIN_NOT_CONFIGURED:
        "The scan service is not configured yet. Please come back a little later.",
      ORIGIN_UNAVAILABLE:
        "The scan service could not be reached. Please try again in a moment.",
      ORIGIN_UNAUTHORIZED:
        "The scan service could not authenticate the request. Please try again in a moment.",
      SCAN_QUEUE_FAILED: "The scan could not be started. Please try again in a moment.",
      SCAN_LOOKUP_FAILED: "The scan result could not be loaded. Please try again in a moment.",
      RATE_LIMITED:
        "Too many scans were started from this network. Please try again a little later.",
      METHOD_NOT_ALLOWED: "This action is not supported. Reload the page and try again.",
      REPORT_LOCKED:
        "This report is not unlocked yet. Open it from the unlock link issued with your purchase.",
      REPORT_NOT_FOUND:
        "That scan result is no longer stored — the 24-hour cache may have expired.",
      INVALID_REPORT_ID: "That report id is not valid. Check the unlock link.",
    },
  },
  legal: {
    updated: "2026-12-01",
    updatedLabel: "Last updated",
    privacy: {
      title: "Privacy Policy",
      description:
        "What Passive Scan collects, why it is used, how long it is kept and which third-party services are involved.",
      lead:
        "Passive Scan (\u201cthe Service\u201d) handles only the minimum information needed to audit publicly observable configuration.",
      sections: [
        {
          heading: "What we collect",
          paragraphs: [
            "The only thing you send us is the domain name you enter. We do not collect names, email addresses or account data.",
            "When you load the site, Cloudflare processes connection data such as your IP address and user agent. The IP address is used only for the Cloudflare Turnstile bot check and for rate limiting how many scans may be started.",
            "For rate limiting, we store only a hash of your IP address combined with a one-hour time window in Cloudflare KV. The hash cannot be reversed into the address and is kept for at most one hour. The IP address itself is never stored.",
          ],
        },
        {
          heading: "Why we use it",
          paragraphs: [],
          items: [
            "To audit the publicly observable settings of the domain you entered and show the result",
            "To block automated abuse and spam",
            "To keep the minimum records needed for incident response and abuse investigation",
          ],
        },
        {
          heading: "How long we keep it",
          paragraphs: [
            "A scan result is cached for 24 hours, keyed by domain name and language, and is deleted automatically when the TTL expires.",
            "The rate-limit hash expires automatically when its one-hour window ends.",
            "The Service has no accounts and does not keep a per-visitor scan history.",
          ],
        },
        {
          heading: "Third-party services",
          paragraphs: [
            "Cloudflare (Pages, KV and Turnstile) provides delivery, caching and bot protection.",
            "Scans query public sources such as DNS, the certificate transparency logs (crt.sh) and RDAP. Only the scanned domain name is sent to them.",
          ],
        },
        {
          heading: "Cookies and analytics",
          paragraphs: [
            "We use no advertising or tracking cookies and no analytics tags. Turnstile may set a cookie to complete its check; Cloudflare's own policy governs how it is handled.",
          ],
        },
        {
          heading: "Passive checks only",
          paragraphs: [
            "The Service only retrieves publicly available information. It never performs port scanning, brute force or exploit delivery.",
          ],
        },
        {
          heading: "Access, correction and deletion",
          paragraphs: [
            "The Service holds no account data, email addresses or directly identifying records. The rate-limit hash cannot be reversed into an IP address and is deleted automatically within one hour. Cached results disappear automatically after 24 hours.",
          ],
        },
        {
          heading: "Changes to this policy",
          paragraphs: [
            "This policy may change as the Service evolves. A revised version applies from the moment it is published on this page.",
          ],
        },
      ],
    },
    terms: {
      title: "Terms of Service",
      description:
        "The conditions, prohibited uses and disclaimers that apply to the free Passive Scan quick scan.",
      lead:
        "These terms (\u201cthe Terms\u201d) govern your use of Passive Scan (\u201cthe Service\u201d). By using the Service you agree to them.",
      sections: [
        {
          heading: "Scope",
          paragraphs: ["These Terms apply to everyone who uses the Service."],
        },
        {
          heading: "The Service",
          paragraphs: [
            "The Service passively audits 20 publicly observable settings, scored out of 100, for the domain you enter, and shows the score, the grade and the top three critical issues free of charge (the T0 quick scan).",
            "Results are cached for 24 hours, so repeating the same scan in the same language may return the stored result.",
          ],
        },
        {
          heading: "Domains you may scan",
          paragraphs: [
            "You may scan only domains you control or domains for which you hold proper authorisation to run a scan.",
          ],
        },
        {
          heading: "Prohibited use",
          paragraphs: [],
          items: [
            "Scanning a third party's domain for reconnaissance, attack or intimidation",
            "Interfering with the Service, overloading it, or sending automated bulk traffic",
            "Circumventing Cloudflare Turnstile or any other protective control",
            "Reselling, republishing or rebranding scan results without the operator's permission",
            "Any other use that breaches applicable law or public order",
          ],
        },
        {
          heading: "No warranty",
          paragraphs: [
            "The Service is provided \u201cas is\u201d. A report summarises externally observable configuration; it is not a vulnerability assessment or a penetration test.",
            "The operator does not warrant the completeness, accuracy or fitness for purpose of any result, nor any item reported as not assessed (NA) because an external source failed or changed.",
          ],
        },
        {
          heading: "Limitation of liability",
          paragraphs: [
            "Except for the operator's wilful misconduct or gross negligence, the operator is not liable for indirect loss or lost profits arising from the use of, or inability to use, the Service. The T0 quick scan is provided free of charge.",
          ],
        },
        {
          heading: "Changes, suspension and termination",
          paragraphs: [
            "The operator may change, suspend or discontinue the Service without prior notice.",
          ],
        },
        {
          heading: "Intellectual property",
          paragraphs: [
            "Rights in the text, design, software and scoring logic of the Service belong to the operator or their licensors.",
          ],
        },
        {
          heading: "Governing law and jurisdiction",
          paragraphs: [
            "These Terms are governed by the laws of Japan. The court with jurisdiction over the operator's place of business has exclusive jurisdiction in the first instance.",
          ],
        },
        {
          heading: "Changes to these Terms",
          paragraphs: [
            "The operator may revise these Terms as needed. A revised version applies from the moment it is published on this page.",
          ],
        },
      ],
    },
  },
};

const zhHK: UiStrings = {
  site: {
    name: "Passive Scan",
    tagline: "只需域名，即可了解外界可見的設定狀況。",
    description:
      "只需輸入域名，即可被動檢測 DNS、電郵認證、HTTPS 標頭與憑證等 20 項對外公開設定。免費快速檢測（T0）會提供分數、等級及三大嚴重問題。",
    tierNote: "T0 免費快速檢測・結果快取 24 小時。",
  },
  nav: {
    label: "主選單",
    home: "檢測",
    privacy: "私隱政策",
    terms: "條款及細則",
    skipToContent: "跳至主要內容",
    language: "語言",
    switchTo: (label: string) => `切換至${label}`,
  },
  footer: {
    legalLabel: "法律資訊",
    scanNote: "僅進行被動檢測，不會進行連接埠掃描、暴力破解或攻擊性測試。",
    disclaimer:
      "本服務僅彙總外界可觀察的設定，並非弱點評估或滲透測試。",
    copyright: (year: number) => `© ${year} Passive Scan`,
  },
  home: {
    title: "免費快速檢測",
    description:
      "只需域名，即可免費檢測 20 項對外公開設定，取得分數、等級及三大嚴重問題。",
    heroHeading: "只需域名，即可了解外界可見的設定",
    heroLead:
      "被動檢查 DNS、電郵認證（SPF、DMARC、DKIM）、HTTPS 標頭、憑證及憑證透明度日誌等 20 個項目，無需註冊。",
    facts: [
      "自動檢查 20 個項目（合計 100 分）",
      "無需註冊・只傳送域名",
      "結果快取 24 小時",
      "僅被動檢測・不進行攻擊性測試",
    ],
    privacyNote: "我們只會傳送域名，不會收集個人資料或認證資訊。",
  },
  form: {
    legend: "要檢測的域名",
    domainLabel: "域名",
    domainPlaceholder: "example.com",
    domainHint: "毋須輸入 https:// 或路徑，只需域名。",
    submit: "免費檢測",
    submitting: "傳送中…",
    turnstileLabel: "機械人防護驗證",
    turnstileLoading: "正在載入驗證元件…",
    turnstileNote: "為防止濫用，本服務使用 Cloudflare Turnstile。",
    turnstileBypassNote: "本機開發環境已略過機械人驗證。",
    turnstileError: "無法載入驗證元件，請重新載入頁面後再試。",
  },
  validation: {
    domainRequired: "請輸入域名。",
    domainInvalid:
      "請輸入 example.com 這類主機名稱（不可包含通訊協定、路徑或 IP 位址）。",
  },
  progress: {
    heading: "正在進行檢測",
    queued: "排隊中，即將開始。",
    running: "正在檢查外界可觀察的設定。",
    elapsed: (seconds: number) => `已用 ${seconds} 秒`,
    slowNote: "一般約 30 秒完成；若超過 60 秒仍未完成，請重新嘗試。",
    timeout: "檢測逾時，請稍後再試。",
    retry: "重新嘗試",
  },
  result: {
    heading: (domain: string) => `${domain} 的檢測結果`,
    scoreLabel: "總分",
    gradeLabel: "等級",
    rawScoreLabel: "套用上限前的分數",
    cappedNote: "已套用分數上限，原因如下。",
    scannedAtLabel: "檢測時間",
    cachedNote: (hours: number) => `現正顯示 ${hours} 小時快取的結果。`,
    categories: {
      mail: "電郵",
      web: "網站",
      domain: "域名與憑證",
    },
    categoryPoints: (earned: number, max: number) => `${earned} / ${max} 分`,
    issuesHeading: "三大嚴重問題",
    issuesEmpty: "未發現嚴重問題。",
    issuesHint:
      "各項目已按負責方（域名及電郵管理商、網站開發商、內部營運）整理為修復步驟。",
    checksHeading: "20 個項目的檢測結果",
    columns: {
      check: "項目",
      status: "判定",
      points: "分數",
    },
    maskedNote: "免費檢測（T0）不顯示完整證據與技術修復步驟。",
    upgradeNote:
      "T1 完整報告提供完整證據、三語修復步驟、驗證步驟及 PDF，並沿用已儲存的檢測結果，毋須重新檢測。",
    reportCta: {
      heading: "查看完整證據與修復步驟",
      sealedTitle: "於 T1 報告中公開",
      sealedHint: "項目名稱、完整證據及技術修復步驟將於 T1 完整報告中公開。",
      sample: "查看範例報告",
      unlock: "開啟此檢測的完整報告",
      unlockHint: "請透過購買時發出的解鎖連結開啟。",
    },
    effortNote: (minutes: number) => `預計總工時 ${minutes} 分鐘`,
    passedHeading: "已符合的項目",
    passedHint: "顯示在目標域名上實際觀測到的設定中，具代表性的項目。",
    evidenceLabel: "觀測值",
    snapshot: {
      heading: "域名環境快照",
      mailProvider: "電郵服務商",
      dnsEdge: "DNS / CDN 邊緣",
      tlsCertificate: "SSL/TLS 憑證",
      daysRemaining: (days: number) => `尚餘 ${days} 日`,
    },
    evidenceLabels: {
      dmarc_record: "DMARC 記錄",
      spf_record: "SPF 記錄",
      dns_record: "DNS 記錄",
      mx_record: "MX 記錄",
      redirect: "重新導向",
      certificate: "憑證",
      tls_protocol: "TLS",
      header_present: "已設定標頭",
      header_missing: "未設定標頭",
      cookie: "Cookie",
      probe: "探測",
      ct_log: "CT 日誌",
      ct_names: "CT 主機名稱",
      rdap: "RDAP",
      caa_record: "CAA 記錄",
      dnssec_status: "DNSSEC",
      verification_record: "擁有權驗證",
      trust_file: "判定理由",
      dkim_delegation: "DKIM 委派",
    },
    checkLabels: {
      MAIL_SPF_EXISTS: "SPF 記錄",
      MAIL_SPF_SYNTAX_POLICY: "SPF 政策",
      MAIL_DMARC_EXISTS: "DMARC 記錄",
      MAIL_DMARC_POLICY: "DMARC 政策",
      MAIL_DKIM_CONFIG: "DKIM 設定",
      MAIL_MX_HYGIENE: "MX 記錄",
      MAIL_MTA_STS_TLS: "MTA-STS",
      WEB_HTTPS_REDIRECT: "HTTPS 重新導向",
      WEB_TLS_CERT_VALIDITY: "憑證有效性",
      WEB_TLS_PROTOCOL: "TLS 版本",
      WEB_HEADER_HSTS: "HSTS",
      WEB_HEADER_CLICKJACK_MIME: "點擊劫持與 MIME",
      WEB_HEADER_CSP: "CSP",
      WEB_COOKIE_FLAGS: "Cookie 屬性",
      WEB_INFO_LEAK_HEADERS: "伺服器資訊外洩",
      DOM_CT_SUBDOMAIN_HYGIENE: "CT 日誌",
      DOM_RDAP_EXPIRY_LOCK: "域名到期",
      DOM_CAA_RECORD: "CAA",
      DOM_DNSSEC_STATUS: "DNSSEC",
      DOM_PUBLIC_TRUST_FILES: "公開驗證檔案",
    },
  },
  report: {
    title: "T1 完整報告",
    description: "T1 完整報告：完整證據、技術修復步驟、驗證步驟及按負責方整理的指示。",
    heading: (domain: string) => `${domain} 的 T1 完整報告`,
    lead: "以 T1 呈現方式重建已儲存的檢測結果，不會重新檢測。",
    sampleBadge: "公開範例（example.com 固定資料）",
    loading: "正在載入報告…",
    lockedHeading: "此報告尚未解鎖",
    findingsHeading: "檢出項目與修復步驟",
    findingsEmpty: "沒有需要處理的項目。",
    evidenceHeading: "完整證據",
    technicalSpecLabel: "技術修復步驟",
    verificationLabel: "驗證步驟",
    emailsHeading: "按負責方整理的指示",
    emailSubjectLabel: "主旨",
    emailItemsLabel: (count: number) => `${count} 個項目`,
    checksHeading: "20 個項目的判定",
    effortLabel: (minutes: number) => `預計總工時 ${minutes} 分鐘`,
    print: "列印 / 儲存為 PDF",
    backToScan: "返回免費檢測",
  },
  status: {
    PASS: "符合",
    WARN: "建議改善",
    FAIL: "需要處理",
    NA: "無法判定",
  },
  grade: {
    A: "優良，建議維持現狀。",
    B: "良好，仍有輕微改善空間。",
    C: "需要改善，多項建議設定尚未套用。",
    D: "有風險，需要盡快處理。",
    F: "嚴重，主要防護措施缺失。",
  },
  errors: {
    generic: "發生未預期的錯誤，請稍後再試。",
    reference: (code: string) => `錯誤代碼：${code}`,
    codes: {
      INVALID_REQUEST: "請求格式不正確，請重新載入頁面後再試。",
      INVALID_DOMAIN: "域名格式不正確，請輸入 example.com 這類域名。",
      INVALID_LOCALE: "不支援此語言，請選擇日本語、English 或繁體中文（香港）。",
      INVALID_JOB_ID: "檢測 ID 不正確，請重新開始檢測。",
      TURNSTILE_FAILED: "機械人驗證失敗，請重新載入頁面再試。",
      ORIGIN_NOT_CONFIGURED: "檢測服務尚未設定完成，請稍後再試。",
      ORIGIN_UNAVAILABLE: "無法連接檢測服務，請稍後再試。",
      ORIGIN_UNAUTHORIZED: "檢測服務的認證發生錯誤，請稍後再試。",
      SCAN_QUEUE_FAILED: "無法開始檢測，請稍後再試。",
      SCAN_LOOKUP_FAILED: "無法取得檢測結果，請稍後再試。",
      RATE_LIMITED: "此網絡短時間內已開始多次檢測，請稍後再試。",
      METHOD_NOT_ALLOWED: "不支援此操作，請重新載入頁面。",
      REPORT_LOCKED: "此報告尚未解鎖，請透過購買時發出的解鎖連結開啟。",
      REPORT_NOT_FOUND: "此檢測結果已不再儲存，可能已超過 24 小時快取期限。",
      INVALID_REPORT_ID: "報告 ID 不正確，請確認解鎖連結。",
    },
  },
  legal: {
    updated: "2026-12-01",
    updatedLabel: "最後更新",
    privacy: {
      title: "私隱政策",
      description: "說明 Passive Scan 所處理的資料、用途、保存期及第三方服務。",
      lead: "Passive Scan（下稱「本服務」）只處理檢測對外可見設定所必需的最少資料。",
      sections: [
        {
          heading: "收集的資料",
          paragraphs: [
            "你只需輸入並傳送域名，我們不會收集姓名、電郵地址或帳戶資料。",
            "載入網站時，Cloudflare 會處理你的 IP 位址及瀏覽器代理等連線資料。IP 位址僅用於 Cloudflare Turnstile 的機械人驗證，以及限制可開始的檢測次數。",
            "進行速率限制時，我們只會在 Cloudflare KV 儲存由 IP 位址與一小時時間窗組合而成的雜湊值。該雜湊值無法還原為 IP 位址，保留期最多一小時。我們不會儲存 IP 位址本身。",
          ],
        },
        {
          heading: "用途",
          paragraphs: [],
          items: [
            "診斷你輸入域名的對外公開設定並顯示結果",
            "防止自動化濫用與垃圾訊息",
            "保留處理故障及調查濫用所需的最少紀錄",
          ],
        },
        {
          heading: "保留期限",
          paragraphs: [
            "檢測結果以域名及語言為鍵快取 24 小時，期滿後自動刪除。",
            "速率限制用的雜湊值會在一小時時間窗結束後自動失效。",
            "本服務沒有帳戶制度，不會按使用者儲存檢測紀錄。",
          ],
        },
        {
          heading: "第三方服務",
          paragraphs: [
            "本服務使用 Cloudflare（Pages、KV、Turnstile）提供配送、快取及機械人防護。",
            "檢測時會查詢 DNS、憑證透明度日誌（crt.sh）、RDAP 等公開資料來源，只會向它們傳送被檢測的域名。",
          ],
        },
        {
          heading: "Cookie 與分析",
          paragraphs: [
            "本服務不使用廣告或追蹤 Cookie，也不使用網站分析標籤。Turnstile 可能為完成驗證而設定 Cookie，其處理方式依 Cloudflare 政策。",
          ],
        },
        {
          heading: "僅限被動檢測",
          paragraphs: [
            "本服務只被動讀取公開資料，不會進行連接埠掃描、暴力破解或傳送攻擊負載。",
          ],
        },
        {
          heading: "查閱、更正與刪除",
          paragraphs: [
            "本服務不設帳戶，不保存姓名、電郵地址或可直接識別身分的紀錄。速率限制用的雜湊值無法還原為 IP 位址，並會在一小時內自動刪除。快取會在 24 小時後自動消失。",
          ],
        },
        {
          heading: "本政策變更",
          paragraphs: ["本政策可能隨服務調整而更新，修訂版本自刊載於本頁起生效。"],
        },
      ],
    },
    terms: {
      title: "條款及細則",
      description: "適用於免費 Passive Scan 快速檢測的條件、禁用行為及免責事項。",
      lead:
        "本條款及細則（下稱「本條款」）訂明 Passive Scan（下稱「本服務」）的使用條件。使用本服務即表示你同意本條款。",
      sections: [
        {
          heading: "適用範圍",
          paragraphs: ["本條款適用於所有使用本服務的人士。"],
        },
        {
          heading: "服務內容",
          paragraphs: [
            "本服務會就被輸入的域名，以 20 個項目、100 分為滿分被動檢測對外可見的設定，並免費顯示分數、等級及三大嚴重問題（T0 免費快速檢測）。",
            "檢測結果快取 24 小時，同一域名、同一語言再次檢測時，可能顯示已儲存的結果。",
          ],
        },
        {
          heading: "可檢測的域名",
          paragraphs: ["你只可檢測由你管理，或你已獲正當授權進行檢測的域名。"],
        },
        {
          heading: "禁止行為",
          paragraphs: [],
          items: [
            "以偵察、攻擊或恐嚇為目的檢測第三方域名",
            "干擾本服務運作、造成過度負荷或自動化大量存取",
            "繞過 Cloudflare Turnstile 或其他防護機制",
            "未獲營運者許可，轉售、轉載或改作檢測結果",
            "其他違反適用法律或公共秩序的行為",
          ],
        },
        {
          heading: "免責聲明",
          paragraphs: [
            "本服務按現狀提供。檢測結果僅彙總外界可觀察的設定，並非弱點評估或滲透測試。",
            "營運者不保證結果的完整性、準確性或特定用途適用性；對於因外部來源故障或變更而無法判定（NA）的項目，營運者亦不承擔責任。",
          ],
        },
        {
          heading: "責任限制",
          paragraphs: [
            "除營運者故意或嚴重疏忽外，營運者不就使用或無法使用本服務所引致的間接損失或利潤損失負上責任。T0 免費快速檢測為免費提供。",
          ],
        },
        {
          heading: "服務變更與中止",
          paragraphs: ["營運者可事先不作通知而變更、暫停或終止本服務。"],
        },
        {
          heading: "知識產權",
          paragraphs: [
            "本服務的文字、設計、程式及評分邏輯的權利，屬於營運者或正當權利人。",
          ],
        },
        {
          heading: "適用法律及司法管轄權",
          paragraphs: [
            "本條款受日本法律管轄。因本服務而產生的爭議，以營運者所在地的法院為第一審專屬管轄法院。",
          ],
        },
        {
          heading: "本條款變更",
          paragraphs: ["營運者可因需要修訂本條款，修訂版本自刊載於本頁起生效。"],
        },
      ],
    },
  },
};

/** Locale -> strings. `Locale` is exhaustive, so a lookup never falls back. */
export const ui: Readonly<Record<Locale, UiStrings>> = {
  ja,
  en,
  "zh-HK": zhHK,
};

export function getUi(locale: Locale): UiStrings {
  return ui[locale];
}

/**
 * Localized message for a BFF `error_code`. Unknown codes degrade to the
 * generic message; pair it with `errors.reference(code)` when a support-only
 * detail is useful.
 */
export function errorMessage(locale: Locale, code: string | null | undefined): string {
  const strings = getUi(locale);
  if (!code) return strings.errors.generic;
  const codes: Readonly<Record<string, string>> = strings.errors.codes;
  return codes[code] ?? strings.errors.generic;
}
