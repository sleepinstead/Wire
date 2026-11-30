export const rules = [
  ["ports", "Possible port scan", "Distinct TCP destination ports contacted by one source on the same destination.", "medium"],
  ["syn", "Repeated SYN activity", "TCP connection starts from the same source.", "high"],
  ["spike", "Traffic spike", "Packets from the same source across all protocols.", "medium"],
] as const;

export type Rule = typeof rules[number][0];
export const echoRule = ["echo", "Repeated ping requests", "ICMP echo requests from the same source.", "low"] as const;
export const echoThreshold = 12;
export const sshRule = ["ssh", "Possible SSH brute-force attempt", "Five failed SSH logins from one source in 60 seconds.", "high"] as const;
export const sshThreshold = 5;
export type AlertSeverity = "high" | "medium" | "low";
export function showAlertPopup(filter: Preferences["popups"], severity: AlertSeverity) {
  return filter === "all" || (filter === "high" && severity === "high");
}
export const ruleUnits: Record<Rule, string> = { ports: "ports", syn: "SYNs", spike: "packets" };
export type Mode = "live" | "demo";
export type Span = "minute" | "all";
export type DemoPace = "presentation" | "observational" | "fast";
export const scoringRules = [
  ["scorePorts", rules[0][1]], ["scoreSyn", rules[1][1]], ["scoreSpike", rules[2][1]],
  ["scoreEcho", echoRule[1]], ["scoreSsh", sshRule[1]],
] as const;
export type ScoreSetting = typeof scoringRules[number][0];
export type EngineSettings = Record<Rule | ScoreSetting, number> & { retention: number; demoPace: DemoPace };
export type Config = EngineSettings & { sound: boolean };

export type Preferences = {
  theme: "system" | "light" | "dark";
  capture: Mode;
  range: Span;
  popups: "all" | "high" | "off";
};

const key = "wire-preferences";
const legacyKey = "itds-preferences";
const legacyThemeKey = "itds-theme";

export function loadPreferences(): Preferences {
  const defaults: Preferences = { theme: "light", capture: "demo", range: "all", popups: "all" };
  try {
    const current = localStorage.getItem(key);
    const legacy = current === null ? localStorage.getItem(legacyKey) : null;
    const legacyTheme = current === null ? localStorage.getItem(legacyThemeKey) : null;
    if (legacyTheme === "dark") defaults.theme = "dark";
    const saved = JSON.parse(current ?? legacy ?? "null");
    const preferences: Preferences = {
      theme: ["system", "light", "dark"].includes(saved?.theme) ? saved.theme : defaults.theme,
      capture: saved?.capture === "live" ? "live" : defaults.capture,
      range: saved?.range === "minute" ? "minute" : defaults.range,
      popups: saved?.popups === "high" || saved?.popups === "off" ? saved.popups : defaults.popups,
    };
    if (current === null && (legacy !== null || legacyTheme !== null)) writePreferences(preferences);
    return preferences;
  } catch { return defaults; }
}

export function writePreferences(value: Preferences): boolean {
  try {
    localStorage.setItem(key, JSON.stringify(value));
    localStorage.removeItem(legacyKey);
    localStorage.removeItem(legacyThemeKey);
    return true;
  } catch {
    return false;
  }
}
