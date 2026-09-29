import { useEffect } from "react";
import Layout from "./components/Layout";
import ProtectedRoute from "./components/ProtectedRoute";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ReportProvider } from "./context/ReportContext";
import { RouterProvider, useRouter, usePathname } from "./context/RouterContext";
import AdminPage from "./pages/AdminPage";
import HistoryPage from "./pages/HistoryPage";
import Login from "./pages/Login";
import QueryPage from "./pages/QueryPage";
import Register from "./pages/Register";
import ResultsPage from "./pages/ResultsPage";

function RedirectHome() {
  const { navigate } = useRouter();
  useEffect(() => {
    navigate("/", { replace: true });
  }, [navigate]);
  return null;
}

function RouteSwitch() {
  const pathname = usePathname();
  const { user } = useAuth();

  if (pathname === "/login") {
    return user ? <RedirectHome /> : <Login />;
  }
  if (pathname === "/register") {
    return user ? <RedirectHome /> : <Register />;
  }
  if (pathname === "/history") {
    return (
      <ProtectedRoute>
        <HistoryPage />
      </ProtectedRoute>
    );
  }
  if (pathname === "/results") {
    return (
      <ProtectedRoute>
        <ResultsPage />
      </ProtectedRoute>
    );
  }
  if (pathname === "/admin") {
    return (
      <ProtectedRoute adminOnly>
        <AdminPage />
      </ProtectedRoute>
    );
  }
  return (
    <ProtectedRoute>
      <QueryPage />
    </ProtectedRoute>
  );
}

function Shell() {
  const pathname = usePathname();
  const { user } = useAuth();
  const bare = pathname === "/login" || pathname === "/register";

  if (bare || !user) {
    return <RouteSwitch />;
  }
  return (
    <Layout>
      <RouteSwitch />
    </Layout>
  );
}

export default function App() {
  return (
    <RouterProvider>
      <AuthProvider>
        <ReportProvider>
          <Shell />
        </ReportProvider>
      </AuthProvider>
    </RouterProvider>
  );
}
