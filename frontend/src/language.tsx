import {createContext, useContext, useLayoutEffect, useState, type ReactNode} from 'react';

export type Language = 'en' | 'pt-BR';
const preference = 'sigilo-language';

function initialLanguage(): Language {
  try {
    const stored = localStorage.getItem(preference);
    if (stored === 'en' || stored === 'pt-BR') return stored;
  } catch { /* Optional display preference. */ }
  return navigator.language.toLowerCase().startsWith('en') ? 'en' : 'pt-BR';
}

const LanguageContext = createContext<{language: Language; selectLanguage: (language: Language) => void}>({
  language: 'pt-BR', selectLanguage: () => {},
});

export function LanguageProvider({children}: {children: ReactNode}) {
  const [language, setLanguage] = useState(initialLanguage);
  useLayoutEffect(() => {document.documentElement.lang = language;}, [language]);

  function selectLanguage(next: Language) {
    setLanguage(next);
    try { localStorage.setItem(preference, next); } catch { /* Optional display preference. */ }
  }

  return <LanguageContext.Provider value={{language, selectLanguage}}>{children}</LanguageContext.Provider>;
}

export function useLanguage() {
  return useContext(LanguageContext);
}
