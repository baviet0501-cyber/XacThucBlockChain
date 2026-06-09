import { promises as fs } from "node:fs";
import path from "node:path";
import type { AuthAudit, Database, LoginChallenge, User } from "./types.js";

const emptyDatabase = (): Database => ({
  users: [],
  challenges: [],
  audits: []
});

const cloneDatabase = (db: Database): Database => structuredClone(db);

export class JsonStore {
  constructor(private readonly filePath: string) {}

  async snapshot(): Promise<Database> {
    return cloneDatabase(await this.read());
  }

  async findUserByEmail(email: string): Promise<User | undefined> {
    const db = await this.read();
    return db.users.find((user) => user.email === email);
  }

  async findUserById(id: string): Promise<User | undefined> {
    const db = await this.read();
    return db.users.find((user) => user.id === id);
  }

  async insertUser(user: User): Promise<User> {
    return this.transaction((db) => {
      db.users.push(user);
      return user;
    });
  }

  async updateUser(id: string, updater: (user: User) => void): Promise<User | undefined> {
    return this.transaction((db) => {
      const user = db.users.find((item) => item.id === id);

      if (!user) {
        return undefined;
      }

      updater(user);
      return user;
    });
  }

  async insertChallenge(challenge: LoginChallenge): Promise<LoginChallenge> {
    return this.transaction((db) => {
      db.challenges.push(challenge);
      return challenge;
    });
  }

  async findChallenge(id: string): Promise<LoginChallenge | undefined> {
    const db = await this.read();
    return db.challenges.find((challenge) => challenge.id === id);
  }

  async updateChallenge(
    id: string,
    updater: (challenge: LoginChallenge) => void
  ): Promise<LoginChallenge | undefined> {
    return this.transaction((db) => {
      const challenge = db.challenges.find((item) => item.id === id);

      if (!challenge) {
        return undefined;
      }

      updater(challenge);
      return challenge;
    });
  }

  async insertAudit(audit: AuthAudit): Promise<AuthAudit> {
    return this.transaction((db) => {
      db.audits.unshift(audit);
      db.audits = db.audits.slice(0, 100);
      return audit;
    });
  }

  async listAudits(): Promise<AuthAudit[]> {
    const db = await this.read();
    return db.audits;
  }

  private async transaction<T>(mutate: (db: Database) => T): Promise<T> {
    const db = await this.read();
    const result = mutate(db);
    await this.write(db);
    return result;
  }

  private async read(): Promise<Database> {
    try {
      const raw = await fs.readFile(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<Database>;

      return {
        users: parsed.users ?? [],
        challenges: parsed.challenges ?? [],
        audits: parsed.audits ?? []
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return emptyDatabase();
      }

      throw error;
    }
  }

  private async write(db: Database): Promise<void> {
    await fs.mkdir(path.dirname(this.filePath), { recursive: true });

    const tempPath = `${this.filePath}.tmp`;
    await fs.writeFile(tempPath, `${JSON.stringify(db, null, 2)}\n`, "utf8");
    await fs.rename(tempPath, this.filePath);
  }
}
