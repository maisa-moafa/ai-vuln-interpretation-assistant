import React from "react";
import { useAuth } from "../context/AuthContext";
import { Link } from "../context/RouterContext";

export default function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();

  return (
    <div className="min-h-screen flex flex-col">
      <header className="bg-brand text-white shadow">
        <div className="max-w-7xl mx-auto px-4 py-3 flex items-center justify-between">
          <Link to="/" className="font-semibold text-lg tracking-tight">
            AI Vulnerability Interpretation Assistant
          </Link>
          {user && (
            <nav className="flex items-center gap-5 text-sm">
              <Link to="/" className="hover:text-brand-light/80 hover:underline">
                Home
              </Link>
              <Link to="/history" className="hover:text-brand-light/80 hover:underline">
                History
              </Link>
              {user.role === "admin" && (
                <Link to="/admin" className="hover:text-brand-light/80 hover:underline">
                  Settings
                </Link>
              )}
              <span className="text-white/70">
                {user.full_name} &middot; <span className="uppercase">{user.role}</span>
              </span>
              <button
                onClick={logout}
                className="bg-white/10 hover:bg-white/20 rounded px-3 py-1 transition-colors"
              >
                Log out
              </button>
            </nav>
          )}
        </div>
      </header>
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 py-6">{children}</main>
      <footer className="text-center text-xs text-gray-400 py-4">
        AI-Powered Security Vulnerability Interpretation Assistant &middot; Graduation Project 2026
      </footer>
    </div>
  );
}
