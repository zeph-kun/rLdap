import { notFound } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import type { Profile } from "@/lib/types";
import { ProfileView } from "@/components/profile-view";

export default async function PersonPage({ params }: PageProps<"/annuaire/[uid]">) {
  const { uid } = await params;
  let profile: Profile;
  try {
    profile = await api<Profile>(`/directory/people/${encodeURIComponent(decodeURIComponent(uid))}`);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) notFound();
    throw err;
  }
  return <ProfileView profile={profile} />;
}
