export class CredentialedURLError extends Error {}
export class UnparseableURLError extends Error {}
export class PrivateURLError extends Error {}
export class NotANameError extends Error {}
export function checkRawAuthority(url: string): void;
export function publicEndpoint(url: string): string;
export function isPublicUrl(url: string): boolean;
export function holdsKey(text: string): boolean;
export function tidyName(kind: string, name: string): string;
export function validName(kind: string, name: string): boolean;
export function sendable(kind: string, target: string, baseUrl?: string): string;
export function shown(kind: string, target: string): string;
