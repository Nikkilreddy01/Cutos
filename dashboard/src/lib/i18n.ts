/**
 * Minimal i18n dictionary (English, Spanish, Hindi) for accessibility & localization baseline.
 */

export type Locale = "en" | "es" | "hi";

export const UI_STRINGS: Record<Locale, Record<string, string>> = {
  en: {
    skipToContent: "Skip to main content",
    studioTitle: "Studio, Integrations & Security",
    devtools: "Dev Tools SQL",
    builder: "Dashboard Builder",
    users: "Users & Roles",
    dls: "DLS / FLS",
    integrations: "Sensor Integrations",
    caseMerge: "Merge Cases",
    save: "Save",
    run: "Run Query",
  },
  es: {
    skipToContent: "Saltar al contenido principal",
    studioTitle: "Estudio, Integraciones y Seguridad",
    devtools: "Consola SQL",
    builder: "Constructor de Paneles",
    users: "Usuarios y Roles",
    dls: "DLS / FLS",
    integrations: "Integraciones de Sensores",
    caseMerge: "Fusionar Casos",
    save: "Guardar",
    run: "Ejecutar consulta",
  },
  hi: {
    skipToContent: "मुख्य सामग्री पर जाएँ",
    studioTitle: "स्टूडियो, इंटीग्रेशन और सुरक्षा",
    devtools: "SQL कंसोल",
    builder: "डैशबोर्ड बिल्डर",
    users: "उपयोगकर्ता और भूमिकाएँ",
    dls: "DLS / FLS",
    integrations: "सेंसर इंटीग्रेशन",
    caseMerge: "केस मर्ज करें",
    save: "सहेजें",
    run: "क्वेरी चलाएँ",
  },
};

export function translate(locale: Locale, key: string): string {
  return UI_STRINGS[locale]?.[key] ?? UI_STRINGS.en[key] ?? key;
}
