export interface User {
  id: string;
  login: string;
  email: string;
  email_verified: boolean;
  is_admin: boolean;
  is_active: boolean;
  created_at: string;
}

export interface SessionInfo {
  id: string;
  user_agent: string | null;
  ip_address: string | null;
  created_at: string;
  last_used_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface ConnectedApp {
  client_id: string;
  name: string;
  description: string;
  scopes: string[];
  active_refresh_tokens: number;
  connected_at: string;
}

export interface OAuthClient {
  id: string;
  client_id: string;
  name: string;
  description: string;
  redirect_uris: string[];
  allowed_scopes: string;
  is_confidential: boolean;
  is_trusted: boolean;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface OAuthClientCreated extends OAuthClient {
  client_secret: string | null;
}

export interface ClientPublicPreview {
  client_id: string;
  name: string;
  description: string;
  is_trusted: boolean;
}

export interface ConsentInfo {
  client: ClientPublicPreview;
  scopes: string[];
  redirect_uri: string;
}

export interface AuthPublicConfig {
  turnstile_enabled: boolean;
  turnstile_site_key: string | null;
}
