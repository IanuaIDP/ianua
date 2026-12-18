import type { ComponentProps } from 'react';
import Link from 'next/link';
import { useTranslations } from 'next-intl';

import { ACCOUNT_LINKS_SHOWN } from '@/constants/landing';

type PrimaryActionLinkProps = Pick<ComponentProps<typeof Link>, 'className' | 'onClick'>;

/** The filled button of the landing page and its header: sign-up, or the docs while sign-up is hidden. */
export function PrimaryActionLink(props: PrimaryActionLinkProps) {
  const tCommon = useTranslations('common');

  if (ACCOUNT_LINKS_SHOWN) {
    return (
      <Link href="/sign-up" {...props}>
        {tCommon('startFree')}
      </Link>
    );
  }

  return (
    <Link href="/help-center" {...props}>
      {tCommon('exploreDocs')}
      <span className="material-symbols-rounded" aria-hidden="true">
        arrow_forward
      </span>
    </Link>
  );
}
