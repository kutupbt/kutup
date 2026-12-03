import { FeedbackButton } from '@kutup/ui/components/feedback'
import { feedbackServices } from '@kutup/session/feedback'
import { BookUser, CalendarDays, FileType, HardDrive, Images, KeyRound, Mail as MailIcon, Map as MapIcon, MessagesSquare, UserRound } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { appUrl } from '@kutup/session/apps'
import { signOut } from '@kutup/session/signOut'
import { useRequiredSession } from '@kutup/session/store'
import { useAccountUiPreferences } from '@kutup/session/uiPreferences'
import { DriveFrame } from '@kutup/drive-screens/DriveFrame'
import { AppSwitcher } from '@kutup/ui/components/app-switcher'
import { UserMenu } from '@kutup/ui/components/user-menu'
import { usePeople } from '@kutup/drive-core/people'
import { StorageMeter } from '@kutup/drive-ui/StorageMeter'
import { useAccountHeadState } from '@kutup/session/useAccountHeadState'
import { HeadStateBanner } from '@kutup/ui/components/head-state-banner'

/** Drive's frame with Kutup's account parts: banner, app switcher, user menu, feedback and storage. */
export function KutupFrame() {
  const { t } = useTranslation()
  const session = useRequiredSession()
  // The account's state here: a rolled-back or forked history, or a long absence.
  const accountHeadState = useAccountHeadState()
  useAccountUiPreferences()
  // Exchange profile keys with the people you share with while Drive is open.
  usePeople()
  return (
    <DriveFrame
      banner={<HeadStateBanner {...accountHeadState} />}
      appSwitcher={
        <AppSwitcher
          currentId="drive"
          apps={[
            { id: 'drive', name: t('apps.drive'), href: appUrl('drive'), icon: <HardDrive /> },
            { id: 'office', name: t('apps.office'), href: appUrl('office'), icon: <FileType /> },
            { id: 'chat', name: t('apps.chat'), href: appUrl('chat'), icon: <MessagesSquare /> },
            { id: 'mail', name: t('apps.mail'), href: appUrl('mail'), icon: <MailIcon /> },
            { id: 'calendar', name: t('apps.calendar'), href: appUrl('calendar'), icon: <CalendarDays /> },
            { id: 'pass', name: t('apps.pass'), href: appUrl('pass'), icon: <KeyRound /> },
            { id: 'contacts', name: t('apps.contacts'), href: appUrl('contacts'), icon: <BookUser /> },
            { id: 'photos', name: t('apps.photos'), href: appUrl('photos'), icon: <Images /> },
            { id: 'maps', name: t('apps.maps'), href: appUrl('maps'), icon: <MapIcon /> },
            { id: 'account', name: t('apps.account'), href: appUrl('account'), icon: <UserRound /> },
          ]}
        />
      }
      sidebarFooter={
        <div className="space-y-2">
          <FeedbackButton app="drive" services={feedbackServices} />
          <StorageMeter />
        </div>
      }
      userMenu={
        <UserMenu
          name={session.username ?? session.address}
          address={session.address}
          settingsHref={appUrl('account', '/settings/profile')}
          onSignOut={() => {
            void signOut().then(() => window.location.assign(appUrl('account', '/login')))
          }}
        />
      }
    />
  )
}
