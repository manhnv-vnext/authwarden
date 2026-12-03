'use server';
import { auth } from '@/auth';

export async function deletePost(id: string) {
  const session = await auth();
  await db.post.delete({ where: { id } });
  await db.audit.create({ data: { by: session?.user?.email } });
}
