/**
 * A minimal client-side router (History API based). The system's frontend
 * has a small, fixed set of screens (Login/Register/Query/Results/History/
 * Admin) so a full routing library is unnecessary; this keeps the
 * dependency footprint small per NFR-07 (maintainability).
 */
import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

interface RouterContextValue {
  path: string;
  navigate: (to: string, options?: { replace?: boolean }) => void;
}

const RouterContext = createContext<RouterContextValue | undefined>(undefined);

function currentLocation(): string {
  return window.location.pathname + window.location.search;
}

export function RouterProvider({ children }: { children: React.ReactNode }) {
  const [path, setPath] = useState(currentLocation());

  useEffect(() => {
    const onPopState = () => setPath(currentLocation());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((to: string, options?: { replace?: boolean }) => {
    if (options?.replace) {
      window.history.replaceState({}, "", to);
    } else {
      window.history.pushState({}, "", to);
    }
    setPath(to);
  }, []);

  const value = useMemo(() => ({ path, navigate }), [path, navigate]);

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter(): RouterContextValue {
  const ctx = useContext(RouterContext);
  if (!ctx) throw new Error("useRouter must be used within a RouterProvider");
  return ctx;
}

/** Returns just the pathname portion (without the query string). */
export function usePathname(): string {
  const { path } = useRouter();
  return path.split("?")[0];
}

/** Returns the current URLSearchParams, updated whenever the route changes. */
export function useQueryParams(): URLSearchParams {
  const { path } = useRouter();
  const queryString = path.includes("?") ? path.split("?")[1] : "";
  return useMemo(() => new URLSearchParams(queryString), [queryString]);
}

export function Link({
  to,
  children,
  className,
  replace,
}: {
  to: string;
  children: React.ReactNode;
  className?: string;
  replace?: boolean;
}) {
  const { navigate } = useRouter();
  return (
    <a
      href={to}
      className={className}
      onClick={(e) => {
        e.preventDefault();
        navigate(to, { replace });
      }}
    >
      {children}
    </a>
  );
}
