import React, { useEffect } from "react";
import { useAuth } from "../context/AuthContext";
import { useRouter } from "../context/RouterContext";
import { Spinner } from "./Common";

export default function ProtectedRoute({
  children,
  adminOnly = false,
}: {
  children: React.ReactNode;
  adminOnly?: boolean;
}) {
  const { user, isLoading } = useAuth();
  const { navigate } = useRouter();

  useEffect(() => {
    if (!isLoading && !user) {
      navigate("/login", { replace: true });
    } else if (!isLoading && user && adminOnly && user.role !== "admin") {
      navigate("/", { replace: true });
    }
  }, [isLoading, user, adminOnly, navigate]);

  if (isLoading) {
    return (
      <div className="py-20 flex justify-center">
        <Spinner label="Checking your session…" />
      </div>
    );
  }

  if (!user || (adminOnly && user.role !== "admin")) {
    return null;
  }

  return <>{children}</>;
}
