import { Layout } from "@/components/Layout";
import { DocPage, DocSection } from "@/components/Prose";
import { Gap } from "@/components/Rich";
import { CONTACT, CONTACT_EMAIL } from "@/lib/site";

// Draft for legal review: confirm every statement before publishing.
// The no-analytics / no-cookie / no-third-party statements describe this site's own
// code (no tracking scripts, bundled fonts). Hosting facts are unknown and marked.
export default function Privacy() {
  return (
    <Layout page="privacy">
      <DocPage
        title="Privacy Policy"
        lead={
          <>
            <p className="text-sm text-subtle">
              Effective date: <Gap>[proof needed — effective date]</Gap>
            </p>
            <p className="mt-5">
              This site is a set of static pages. The pages contain no analytics, tracking or advertising scripts, set no cookies and load no third-party resources; fonts are bundled with the site. The server that hosts the pages may log requests: <Gap>[proof needed — hosting provider and what it logs]</Gap>.
            </p>
          </>
        }
      >
        <DocSection title="1. Information we collect">
          <p>
            The pages ask for nothing and send nothing. Copy buttons write text to your clipboard in your browser only. <Gap>[proof needed — what the hosting provider records for each request, such as IP address and user agent]</Gap>
          </p>
        </DocSection>
        <DocSection title="2. How we use it">
          <p><Gap>[proof needed — purpose of any hosting logs]</Gap></p>
        </DocSection>
        <DocSection title="3. Cookies and analytics">
          <p>None. The pages set no cookies and run no analytics.</p>
        </DocSection>
        <DocSection title="4. Sharing and processors">
          <p>
            <Gap>[proof needed — hosting provider]</Gap>. Links to GitHub, npm and other sites take you to those sites, which have their own policies.
          </p>
        </DocSection>
        <DocSection title="5. Retention">
          <p><Gap>[proof needed — log retention period of the hosting provider]</Gap></p>
        </DocSection>
        <DocSection title="6. Your choices">
          <p><Gap>[proof needed — how to request access to or deletion of any logged data]</Gap></p>
        </DocSection>
        <DocSection title="7. Children">
          <p><Gap>[proof needed — minimum age, if any]</Gap></p>
        </DocSection>
        <DocSection title="8. Changes to this policy">
          <p>Changes are published on this page with a new effective date.</p>
        </DocSection>
        <DocSection title="9. Contact">
          <p>
            Montimage: <a href={CONTACT} className="text-ink underline decoration-line-strong underline-offset-4 hover:decoration-signal">{CONTACT_EMAIL}</a>
          </p>
        </DocSection>
      </DocPage>
    </Layout>
  );
}
