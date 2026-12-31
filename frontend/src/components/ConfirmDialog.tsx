import { AlertDialog, Button } from "@heroui/react";
import { AlertTriangle } from "lucide-react";
import { useI18n } from "../i18n";

export function ConfirmDialog({
  isOpen,
  title,
  message,
  confirmLabel,
  onClose,
  onConfirm,
}: {
  isOpen: boolean;
  title: string;
  message: string;
  confirmLabel?: string;
  onClose: () => void;
  onConfirm: () => void;
}) {
  const { t } = useI18n();

  return (
    <AlertDialog>
      <AlertDialog.Backdrop
        isOpen={isOpen}
        onOpenChange={(open) => {
          if (!open) onClose();
        }}
      >
        <AlertDialog.Container placement="center">
          <AlertDialog.Dialog className="sm:max-w-md">
            <AlertDialog.CloseTrigger />
            <AlertDialog.Header>
              <AlertDialog.Icon status="danger">
                <AlertTriangle aria-hidden="true" className="size-5" />
              </AlertDialog.Icon>
              <AlertDialog.Heading>{title}</AlertDialog.Heading>
            </AlertDialog.Header>
            <AlertDialog.Body>
              <p className="text-sm text-muted">{message}</p>
            </AlertDialog.Body>
            <AlertDialog.Footer>
              <Button type="button" variant="secondary" onPress={onClose}>
                {t("Cancel")}
              </Button>
              <Button
                type="button"
                variant="danger"
                onPress={() => {
                  onConfirm();
                  onClose();
                }}
              >
                {confirmLabel || t("Delete")}
              </Button>
            </AlertDialog.Footer>
          </AlertDialog.Dialog>
        </AlertDialog.Container>
      </AlertDialog.Backdrop>
    </AlertDialog>
  );
}
