import React, { useState } from 'react';
import type { CollectionInfo } from '../api/types';
import { DocPreviewDrawer, type DocTarget } from '../components/workbench/DocPreviewDrawer';
import { QueryConsole, type ExternalDslPayload } from '../components/workbench/QueryConsole';

interface ConsolePageProps {
  collections: CollectionInfo[];
  initialKind?: string | null;
  externalDsl?: ExternalDslPayload | null;
  onConsumeExternalDsl?: () => void;
}

export const ConsolePage: React.FC<ConsolePageProps> = ({
  collections,
  initialKind,
  externalDsl,
  onConsumeExternalDsl,
}) => {
  const [previewTarget, setPreviewTarget] = useState<DocTarget | null>(null);

  return (
    <>
      <QueryConsole
        collections={collections}
        initialKind={initialKind}
        externalDsl={externalDsl}
        onConsumeExternalDsl={onConsumeExternalDsl}
        onOpenRefDoc={setPreviewTarget}
      />
      <DocPreviewDrawer target={previewTarget} onClose={() => setPreviewTarget(null)} />
    </>
  );
};

export default ConsolePage;
