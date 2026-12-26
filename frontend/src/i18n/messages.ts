export type Locale = "ru" | "en";

export interface Messages {
  meta: {
    titles: {
      login: string;
      register: string;
      consent: string;
      account: string;
      "admin-clients": string;
      default: string;
    };
  };
  common: {
    skipToContent: string;
    cancel: string;
    close: string;
    closeWindow: string;
    closeNotification: string;
    notifications: string;
    loading: string;
    themeToLight: string;
    themeToDark: string;
    themeLight: string;
    themeDark: string;
    langGroupLabel: string;
    authFooter: string;
    githubRepoLabel: string;
    turnstileError: string;
    signInContext: (clientName: string) => string;
    roleAdmin: string;
    roleUser: string;
    adminBadgeShort: string;
    userBadgeShort: string;
    active: string;
    blocked: string;
    confidential: string;
    publicPkce: string;
    trustedSso: string;
    disabled: string;
    unverifiedBadge: string;
    you: string;
    unknownDevice: string;
  };
  nav: {
    mainAria: string;
    account: string;
    clients: string;
    logout: string;
  };
  scopesShort: Record<string, string>;
  scopesConsent: Record<string, string>;
  login: {
    title: string;
    subtitleClient: string;
    subtitleDefault: string;
    loginLabel: string;
    loginPlaceholder: string;
    passwordLabel: string;
    passwordPlaceholder: string;
    showPassword: string;
    hidePassword: string;
    submit: string;
    submitting: string;
    noAccount: string;
    registerLink: string;
    errorFallback: string;
  };
  register: {
    title: string;
    subtitle: string;
    loginLabel: string;
    loginPlaceholder: string;
    emailLabel: string;
    emailHint: string;
    emailPlaceholder: string;
    passwordLabel: string;
    passwordPlaceholder: string;
    showPassword: string;
    hidePassword: string;
    submit: string;
    submitting: string;
    hasAccount: string;
    loginLink: string;
    errorFallback: string;
  };
  consent: {
    title: string;
    subtitle: (login: string, email: string) => string;
    leadPrefix: string;
    leadSuffix: string;
    returnTo: string;
    cancel: string;
    approve: string;
    approving: string;
    missingParams: string;
    loadError: string;
    submitError: string;
  };
  account: {
    title: string;
    subtitle: string;
    profileTitle: string;
    loginLabel: string;
    emailLabel: string;
    saveEmail: string;
    savingEmail: string;
    emailUpdated: string;
    emailError: string;
    passwordTitle: string;
    currentPassword: string;
    newPassword: string;
    updatePassword: string;
    updatingPassword: string;
    passwordUpdated: string;
    passwordUpdatedToast: string;
    passwordUpdatedDesc: string;
    passwordError: string;
    connectedAppsTitle: (count: number) => string;
    connectedAppsDescPrefix: string;
    connectedAppsEmpty: string;
    refreshTokensCount: (count: number) => string;
    lastAccess: (date: string) => string;
    revokeAccess: string;
    revokeError: string;
    revokedToast: (name: string) => string;
    revokedToastDesc: string;
    sessionsTitle: (count: number) => string;
    currentSession: string;
    sessionMeta: (ip: string, date: string) => string;
    terminateSession: string;
    sessionTerminated: string;
    revokeDialogTitle: string;
    revokeDialogPrefix: string;
    revokeDialogSuffix: string;
    revokeDialogConfirm: string;
  };
  admin: {
    title: string;
    subtitle: string;
    newClientBtn: string;
    tabsAria: string;
    clientsTab: (count: number) => string;
    usersTab: (count: number) => string;
    secretBannerTitle: (name: string) => string;
    closeSecretBanner: string;
    secretBannerDescPrefix: string;
    secretBannerDescMiddle: string;
    secretBannerDescSuffix: string;
    copyClientId: string;
    copyClientSecret: string;
    copiedToast: (label: string) => string;
    emptyClients: string;
    redirectUrisLabel: string;
    enableConsent: string;
    makeTrusted: string;
    disableClient: string;
    enableClient: string;
    newSecret: string;
    deleteClient: string;
    tableLogin: string;
    tableEmail: string;
    tableRole: string;
    tableStatus: string;
    tableActions: string;
    removeAdmin: string;
    makeAdmin: string;
    blockUser: string;
    unblockUser: string;
    clientCreatedToast: (name: string) => string;
    clientCreateError: string;
    secretRotatedToast: string;
    secretRotatedDesc: string;
    secretRotateError: string;
    clientUpdateError: string;
    clientDeletedToast: (name: string) => string;
    clientDeleteError: string;
    userUpdatedToast: (login: string) => string;
    userUpdateError: string;
    createDialogTitle: string;
    createDialogDesc: string;
    siteNameLabel: string;
    siteNamePlaceholder: string;
    clientIdLabel: string;
    clientIdPlaceholder: string;
    redirectUrisFieldLabel: string;
    redirectUrisPlaceholder: string;
    confidentialTitle: string;
    confidentialDescPrefix: string;
    confidentialDescSuffix: string;
    trustedTitle: string;
    trustedDesc: string;
    createSubmit: string;
    creatingSubmit: string;
    deleteDialogTitle: string;
    deleteDialogPrefix: string;
    deleteDialogSuffix: string;
  };
}

export const MESSAGES: Record<Locale, Messages> = {
  ru: {
    meta: {
      titles: {
        login: "Вход | KeksAuth",
        register: "Регистрация | KeksAuth",
        consent: "Разрешение доступа | KeksAuth",
        account: "Мой аккаунт | KeksAuth",
        "admin-clients": "Администрирование | KeksAuth",
        default: "KeksAuth — Единый вход",
      },
    },
    common: {
      skipToContent: "Перейти к содержимому",
      cancel: "Отмена",
      close: "Закрыть",
      closeWindow: "Закрыть окно",
      closeNotification: "Закрыть уведомление",
      notifications: "Уведомления",
      loading: "Загрузка…",
      themeToLight: "Переключить на светлую тему",
      themeToDark: "Переключить на тёмную тему",
      themeLight: "Светлая",
      themeDark: "Тёмная",
      langGroupLabel: "Выбор языка",
      authFooter: "Единый вход · OAuth 2.0 & OpenID Connect",
      githubRepoLabel: "Репозиторий KeksAuth на GitHub",
      turnstileError: "Не удалось загрузить проверку безопасности. Отключите блокировщик или обновите страницу.",
      signInContext: (name) => `Вход в «${name}»`,
      roleAdmin: "Администратор",
      roleUser: "Пользователь",
      adminBadgeShort: "Admin",
      userBadgeShort: "User",
      active: "Активен",
      blocked: "Заблокирован",
      confidential: "Confidential",
      publicPkce: "Public / PKCE",
      trustedSso: "Trusted SSO",
      disabled: "Отключён",
      unverifiedBadge: "Без проверки",
      you: "Это вы",
      unknownDevice: "Неизвестное устройство",
    },
    nav: {
      mainAria: "Основная",
      account: "Аккаунт",
      clients: "Приложения",
      logout: "Выйти",
    },
    scopesShort: {
      openid: "ID аккаунта",
      profile: "Логин и роль",
      email: "Email",
      offline_access: "Refresh token",
    },
    scopesConsent: {
      openid: "Подтвердить вашу личность (ID пользователя)",
      profile: "Прочитать ваш логин и роль",
      email: "Прочитать ваш email",
      offline_access: "Поддерживать сессию (refresh token)",
    },
    login: {
      title: "Вход в аккаунт",
      subtitleClient: "Авторизуйтесь, чтобы продолжить переход в приложение.",
      subtitleDefault: "Используйте ваш логин и пароль.",
      loginLabel: "Логин",
      loginPlaceholder: "например, admin…",
      passwordLabel: "Пароль",
      passwordPlaceholder: "Введите пароль…",
      showPassword: "Показать пароль",
      hidePassword: "Скрыть пароль",
      submit: "Войти",
      submitting: "Вход…",
      noAccount: "Нет аккаунта?",
      registerLink: "Зарегистрироваться",
      errorFallback: "Не удалось выполнить вход",
    },
    register: {
      title: "Регистрация",
      subtitle: "Создайте аккаунт для доступа ко всем вашим сайтам.",
      loginLabel: "Логин",
      loginPlaceholder: "латиница, цифры, . _ -…",
      emailLabel: "Email",
      emailHint: "Обязательно, без подтверждения письмом.",
      emailPlaceholder: "you@example.com…",
      passwordLabel: "Пароль",
      passwordPlaceholder: "Минимум 8 символов…",
      showPassword: "Показать пароль",
      hidePassword: "Скрыть пароль",
      submit: "Создать аккаунт",
      submitting: "Создание…",
      hasAccount: "Уже есть аккаунт?",
      loginLink: "Войти",
      errorFallback: "Не удалось зарегистрироваться",
    },
    consent: {
      title: "Аутентификация в сервисе",
      subtitle: (login, email) => `Аккаунт: ${login} (${email})`,
      leadPrefix: "Вы собираетесь аутентифицироваться на сервисе",
      leadSuffix: ". Он получит доступ к следующим данным:",
      returnTo: "Возврат на:",
      cancel: "Отмена",
      approve: "Разрешить и войти",
      approving: "Переход…",
      missingParams: "Отсутствуют параметры OAuth-запроса.",
      loadError: "Не удалось загрузить запрос",
      submitError: "Ошибка подтверждения доступа",
    },
    account: {
      title: "Мой аккаунт",
      subtitle: "Управление профилем, паролем, подключёнными приложениями и сессиями.",
      profileTitle: "Профиль",
      loginLabel: "Логин",
      emailLabel: "Email",
      saveEmail: "Сохранить email",
      savingEmail: "Сохранение…",
      emailUpdated: "Email обновлён",
      emailError: "Ошибка сохранения",
      passwordTitle: "Смена пароля",
      currentPassword: "Текущий пароль",
      newPassword: "Новый пароль",
      updatePassword: "Обновить пароль",
      updatingPassword: "Обновление…",
      passwordUpdated: "Пароль изменён. Остальные сессии и все refresh-токены отозваны.",
      passwordUpdatedToast: "Пароль изменён",
      passwordUpdatedDesc: "Остальные сессии и refresh-токены отозваны.",
      passwordError: "Ошибка смены пароля",
      connectedAppsTitle: (count) => `Мои подключённые приложения (${count})`,
      connectedAppsDescPrefix:
        "Если отозвать доступ, запомненное согласие удалится и все активные refresh-токены этого сайта будут немедленно аннулированы (даже если сайт не вызвал",
      connectedAppsEmpty: "Вы ещё не давали доступ ни одному приложению.",
      refreshTokensCount: (count) => `Refresh-токенов: ${count}`,
      lastAccess: (date) => `Последний доступ: ${date}`,
      revokeAccess: "Отозвать доступ",
      revokeError: "Не удалось отозвать доступ",
      revokedToast: (name) => `Доступ отозван: ${name}`,
      revokedToastDesc: "Согласие удалено, refresh-токены аннулированы.",
      sessionsTitle: (count) => `Активные SSO-сессии (${count})`,
      currentSession: "Текущая",
      sessionMeta: (ip, date) => `IP: ${ip} · Последняя активность: ${date}`,
      terminateSession: "Завершить",
      sessionTerminated: "Сессия завершена",
      revokeDialogTitle: "Отозвать доступ?",
      revokeDialogPrefix: "Приложение",
      revokeDialogSuffix:
        "потеряет все активные refresh-токены и при следующем входе снова запросит разрешение.",
      revokeDialogConfirm: "Подтвердить отзыв",
    },
    admin: {
      title: "Администрирование",
      subtitle: "Подключайте ваши сайты и управляйте пользователями KeksAuth.",
      newClientBtn: "Новое приложение",
      tabsAria: "Разделы администрирования",
      clientsTab: (count) => `Приложения (${count})`,
      usersTab: (count) => `Пользователи (${count})`,
      secretBannerTitle: (name) => `Сохраните секрет для «${name}»`,
      closeSecretBanner: "Закрыть предупреждение о секрете",
      secretBannerDescPrefix: "",
      secretBannerDescMiddle: "показывается только один раз — скопируйте его в",
      secretBannerDescSuffix: "вашего сайта.",
      copyClientId: "Скопировать client_id",
      copyClientSecret: "Скопировать client_secret",
      copiedToast: (label) => `Скопировано: ${label}`,
      emptyClients:
        "Пока нет подключённых приложений. Нажмите «Новое приложение», чтобы добавить первый сайт.",
      redirectUrisLabel: "Redirect URIs:",
      enableConsent: "Вкл. consent",
      makeTrusted: "Сделать trusted",
      disableClient: "Выключить",
      enableClient: "Включить",
      newSecret: "Новый secret",
      deleteClient: "Удалить",
      tableLogin: "Логин",
      tableEmail: "Email",
      tableRole: "Роль",
      tableStatus: "Статус",
      tableActions: "Действия",
      removeAdmin: "Снять admin",
      makeAdmin: "Сделать admin",
      blockUser: "Блокировать",
      unblockUser: "Разблокировать",
      clientCreatedToast: (name) => `Приложение «${name}» создано`,
      clientCreateError: "Не удалось создать приложение",
      secretRotatedToast: "Выпущен новый client_secret",
      secretRotatedDesc: "Сохраните его сейчас — старый секрет больше не действует.",
      secretRotateError: "Не удалось обновить секрет",
      clientUpdateError: "Ошибка обновления",
      clientDeletedToast: (name) => `Приложение «${name}» удалено`,
      clientDeleteError: "Не удалось удалить приложение",
      userUpdatedToast: (login) => `Обновлён пользователь ${login}`,
      userUpdateError: "Ошибка обновления пользователя",
      createDialogTitle: "Новое приложение",
      createDialogDesc: "Зарегистрируйте сайт или приложение для входа через KeksAuth.",
      siteNameLabel: "Название сайта",
      siteNamePlaceholder: "Мой блог…",
      clientIdLabel: "client_id (необязательно)",
      clientIdPlaceholder: "автогенерация…",
      redirectUrisFieldLabel: "Redirect URIs (по одному в строке)",
      redirectUrisPlaceholder: "http://localhost:3000/callback…",
      confidentialTitle: "Серверное приложение (Confidential)",
      confidentialDescPrefix: "Выдаст",
      confidentialDescSuffix: "для обмена кода на бэкенде.",
      trustedTitle: "Доверенный сайт (Trusted SSO)",
      trustedDesc: "Пропускать экран подтверждения доступа.",
      createSubmit: "Создать",
      creatingSubmit: "Создание…",
      deleteDialogTitle: "Удалить приложение?",
      deleteDialogPrefix: "Приложение",
      deleteDialogSuffix:
        ", его коды авторизации, refresh-токены и согласия будут удалены безвозвратно.",
    },
  },
  en: {
    meta: {
      titles: {
        login: "Sign in | KeksAuth",
        register: "Sign up | KeksAuth",
        consent: "Authorize access | KeksAuth",
        account: "My account | KeksAuth",
        "admin-clients": "Administration | KeksAuth",
        default: "KeksAuth — Single Sign-On",
      },
    },
    common: {
      skipToContent: "Skip to content",
      cancel: "Cancel",
      close: "Close",
      closeWindow: "Close dialog",
      closeNotification: "Dismiss notification",
      notifications: "Notifications",
      loading: "Loading…",
      themeToLight: "Switch to light theme",
      themeToDark: "Switch to dark theme",
      themeLight: "Light",
      themeDark: "Dark",
      langGroupLabel: "Language selector",
      authFooter: "Single Sign-On · OAuth 2.0 & OpenID Connect",
      githubRepoLabel: "KeksAuth repository on GitHub",
      turnstileError: "Could not load the security check. Disable any blocker or reload the page.",
      signInContext: (name) => `Sign in to “${name}”`,
      roleAdmin: "Administrator",
      roleUser: "User",
      adminBadgeShort: "Admin",
      userBadgeShort: "User",
      active: "Active",
      blocked: "Blocked",
      confidential: "Confidential",
      publicPkce: "Public / PKCE",
      trustedSso: "Trusted SSO",
      disabled: "Disabled",
      unverifiedBadge: "Unverified",
      you: "This is you",
      unknownDevice: "Unknown device",
    },
    nav: {
      mainAria: "Primary",
      account: "Account",
      clients: "Apps",
      logout: "Sign out",
    },
    scopesShort: {
      openid: "Account ID",
      profile: "Login & role",
      email: "Email",
      offline_access: "Refresh token",
    },
    scopesConsent: {
      openid: "Verify your identity (user ID)",
      profile: "Read your login and role",
      email: "Read your email address",
      offline_access: "Maintain your session (refresh token)",
    },
    login: {
      title: "Sign in to your account",
      subtitleClient: "Sign in to continue to the application.",
      subtitleDefault: "Enter your login and password.",
      loginLabel: "Login",
      loginPlaceholder: "e.g., admin…",
      passwordLabel: "Password",
      passwordPlaceholder: "Enter password…",
      showPassword: "Show password",
      hidePassword: "Hide password",
      submit: "Sign in",
      submitting: "Signing in…",
      noAccount: "No account yet?",
      registerLink: "Create one",
      errorFallback: "Could not sign in",
    },
    register: {
      title: "Create account",
      subtitle: "Sign up to access all your connected sites.",
      loginLabel: "Login",
      loginPlaceholder: "letters, digits, . _ -…",
      emailLabel: "Email",
      emailHint: "Required, no email verification.",
      emailPlaceholder: "you@example.com…",
      passwordLabel: "Password",
      passwordPlaceholder: "At least 8 characters…",
      showPassword: "Show password",
      hidePassword: "Hide password",
      submit: "Create account",
      submitting: "Creating…",
      hasAccount: "Already have an account?",
      loginLink: "Sign in",
      errorFallback: "Could not create account",
    },
    consent: {
      title: "Authorize application",
      subtitle: (login, email) => `Account: ${login} (${email})`,
      leadPrefix: "You are about to sign in to",
      leadSuffix: ". It will receive access to the following data:",
      returnTo: "Redirect to:",
      cancel: "Cancel",
      approve: "Allow & continue",
      approving: "Redirecting…",
      missingParams: "Missing OAuth request parameters.",
      loadError: "Failed to load authorization request",
      submitError: "Failed to confirm access",
    },
    account: {
      title: "My account",
      subtitle: "Manage your profile, password, connected apps, and active sessions.",
      profileTitle: "Profile",
      loginLabel: "Login",
      emailLabel: "Email",
      saveEmail: "Save email",
      savingEmail: "Saving…",
      emailUpdated: "Email updated",
      emailError: "Failed to save",
      passwordTitle: "Change password",
      currentPassword: "Current password",
      newPassword: "New password",
      updatePassword: "Update password",
      updatingPassword: "Updating…",
      passwordUpdated: "Password updated. Other sessions and all refresh tokens were revoked.",
      passwordUpdatedToast: "Password updated",
      passwordUpdatedDesc: "Other sessions and refresh tokens were revoked.",
      passwordError: "Failed to change password",
      connectedAppsTitle: (count) => `Connected apps (${count})`,
      connectedAppsDescPrefix:
        "Revoking access removes the saved consent and immediately invalidates all active refresh tokens for this app (even if the site never called",
      connectedAppsEmpty: "You have not granted access to any apps yet.",
      refreshTokensCount: (count) => `Refresh tokens: ${count}`,
      lastAccess: (date) => `Last access: ${date}`,
      revokeAccess: "Revoke access",
      revokeError: "Failed to revoke access",
      revokedToast: (name) => `Access revoked: ${name}`,
      revokedToastDesc: "Consent removed and refresh tokens invalidated.",
      sessionsTitle: (count) => `Active SSO sessions (${count})`,
      currentSession: "Current",
      sessionMeta: (ip, date) => `IP: ${ip} · Last activity: ${date}`,
      terminateSession: "Revoke",
      sessionTerminated: "Session revoked",
      revokeDialogTitle: "Revoke access?",
      revokeDialogPrefix: "App",
      revokeDialogSuffix:
        "will lose all active refresh tokens and will ask for permission again on the next sign-in.",
      revokeDialogConfirm: "Confirm revoke",
    },
    admin: {
      title: "Administration",
      subtitle: "Register your sites and manage KeksAuth users.",
      newClientBtn: "New app",
      tabsAria: "Administration sections",
      clientsTab: (count) => `Apps (${count})`,
      usersTab: (count) => `Users (${count})`,
      secretBannerTitle: (name) => `Save the secret for “${name}”`,
      closeSecretBanner: "Dismiss secret notice",
      secretBannerDescPrefix: "",
      secretBannerDescMiddle: "is shown only once — copy it into your site’s",
      secretBannerDescSuffix: "file.",
      copyClientId: "Copy client_id",
      copyClientSecret: "Copy client_secret",
      copiedToast: (label) => `Copied: ${label}`,
      emptyClients: "No apps registered yet. Click “New app” to add your first site.",
      redirectUrisLabel: "Redirect URIs:",
      enableConsent: "Require consent",
      makeTrusted: "Make trusted",
      disableClient: "Disable",
      enableClient: "Enable",
      newSecret: "Rotate secret",
      deleteClient: "Delete",
      tableLogin: "Login",
      tableEmail: "Email",
      tableRole: "Role",
      tableStatus: "Status",
      tableActions: "Actions",
      removeAdmin: "Remove admin",
      makeAdmin: "Make admin",
      blockUser: "Block",
      unblockUser: "Unblock",
      clientCreatedToast: (name) => `App “${name}” created`,
      clientCreateError: "Failed to create app",
      secretRotatedToast: "New client_secret issued",
      secretRotatedDesc: "Save it now — the previous secret no longer works.",
      secretRotateError: "Failed to rotate secret",
      clientUpdateError: "Failed to update app",
      clientDeletedToast: (name) => `App “${name}” deleted`,
      clientDeleteError: "Failed to delete app",
      userUpdatedToast: (login) => `Updated user ${login}`,
      userUpdateError: "Failed to update user",
      createDialogTitle: "New app",
      createDialogDesc: "Register a website or app to sign in with KeksAuth.",
      siteNameLabel: "Site name",
      siteNamePlaceholder: "My blog…",
      clientIdLabel: "client_id (optional)",
      clientIdPlaceholder: "auto-generated…",
      redirectUrisFieldLabel: "Redirect URIs (one per line)",
      redirectUrisPlaceholder: "http://localhost:3000/callback…",
      confidentialTitle: "Server app (Confidential)",
      confidentialDescPrefix: "Issues a",
      confidentialDescSuffix: "for backend code exchange.",
      trustedTitle: "Trusted site (Trusted SSO)",
      trustedDesc: "Skip the authorization consent screen.",
      createSubmit: "Create",
      creatingSubmit: "Creating…",
      deleteDialogTitle: "Delete app?",
      deleteDialogPrefix: "App",
      deleteDialogSuffix:
        ", its authorization codes, refresh tokens, and consents will be permanently deleted.",
    },
  },
};
