# How to get your Abuse.ch Auth-Key (URLhaus + MalwareBazaar)

You’ve already signed up and created a profile. Use the same account to get the **Auth-Key** (API key).

## Steps

1. **Log in**
   - Go to **https://auth.abuse.ch/**
   - Sign in with the same method you used (X, Google, LinkedIn, or GitHub).

2. **Find your Auth-Key**
   - After login you should be on your **dashboard** or **profile**.
   - Look for:
     - **“Auth-Key”** or **“API key”**
     - A **“Profile”** or **“Account”** / **“API access”** section
   - If you don’t see it on the first page:
     - Open **https://urlhaus.abuse.ch/** (or **https://bazaar.abuse.ch/**) while logged in.
     - Look for **API**, **“Get API key”**, or **“Authentication”** in the menu or footer.
     - The key is often shown in the API documentation page when you’re logged in.

3. **Copy the key**
   - Copy the full key (long string).
   - Put it in your project `.env` file:
     ```bash
     ABUSE_CH_AUTH_KEY=paste_your_key_here
     ```
   - No quotes, no spaces. Restart the Threat Collector UI after saving.

## If you still can’t find it

- **Contact:** Abuse.ch auth is run with Spamhaus Technology. If the dashboard doesn’t show an Auth-Key, use their contact form:  
  **https://www.spamhaus.com/contact-us-abuse-ch/**
- **Docs:** **https://abusech.docs.spamhaus.com/** (API reference; sometimes the key or “how to get key” is mentioned there).

## One key for both

The same **ABUSE_CH_AUTH_KEY** is used for:
- **URLhaus** (malware URLs)
- **MalwareBazaar** (malware samples)

No need for a separate key per service.
