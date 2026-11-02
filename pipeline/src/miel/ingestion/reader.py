# Lecture incrémentale des logs
import json
import logging
from pathlib import Path

#crée un logger nommé d'après le module : les avertissements seront visibles dans le système de logs utilisé par l'application.
logger = logging.getLogger(__name__)


DEFAULT_LOG_PATH = ( 
    Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "cowrie-sample.txt"
) #path pour aller au fichier de test cowrie-sample.txt, en partant du fichier actuel

DEFAULT_OFFSET_PATH = Path(".offset") #offset sauvegardé dans le fichier .offset dans le répertoire courant


def load_offset(offset_path: Path = DEFAULT_OFFSET_PATH):
    """Lit l'offset sauvegardé, ou retourne 0 si le fichier n'existe pas (1er lancement) ou est invalide."""
    try:
        #read_text() lit le fichier en texte, strip() enlève les espaces et retours à la ligne, et converti en entier avec int
        offset = int(Path(offset_path).read_text().strip()) # Lit l'offset depuis le fichier
        logger.debug("offset chargé depuis ",offset_path, ": ", offset, " octets")
        return max(0, offset)
    except (FileNotFoundError, ValueError):
        # Au premier lancement le fichier existe pas. 
        logger.info("Aucun offset valide trouvé dans ", offset_path, ", démarrage à 0")
        return 0


def save_offset(offset, offset_path: Path = DEFAULT_OFFSET_PATH):
    """Sauvegarde l'offset en écrivant d'abord dans un fichier temporaire."""
    #au cas ou offset_path était en chaine et pas en path
    offset_path = Path(offset_path)

    #variable temporaire pr l'ecriture de l'offset et sauvegarde du fichier d'offset avec extension .tmp.
    tmp = offset_path.with_name(offset_path.name + ".tmp")
    tmp.write_text(str(offset))
    tmp.replace(offset_path)
    logger.debug("offset sauvegardé dans ", offset_path, " : ", offset, " octets")


def read_new_events(log_path: Path = DEFAULT_LOG_PATH, offset_path: Path = DEFAULT_OFFSET_PATH) -> list[dict]:
    """Lit les nouvelles lignes JSON et les renvoie sous forme de liste de dictionnaires.

    on ouvre le fichier en binaire pour que seek() et l'offset comptent des octets.
    Une ligne sans saut de ligne final est incomplète et relue plus tard.
    """

    #au cas ou log_path était en chaine et pas en path
    log_path = Path(log_path)
    #récupère la dernière position.
    offset = load_offset(offset_path)
    # La liste qui contiendra les événements JSON décodés.
    events: list[dict] = []
    lignes = 0
    lignes_non = 0

    logger.info("fichier : ", log_path, " - offset : ", offset, " octets")

    # rb = read binary
    with log_path.open("rb") as f:
        # Si le log a été tronqué ou remplacé et est maintenant plus petit, l'ancien offset n'est plus valable donc on recommence. 
        if offset > log_path.stat().st_size:
            logger.warning("Fichier tronqué ou renouvelé, offset remis à 0")
            offset = 0

        f.seek(offset) #curseur de lecture a l'offset.

        while True:
            # readline() lit tout jusquau prochain saut de ligne (inclus)
            line = f.readline()
            # Si la ligne n'a pas de '\n', elle peut être encore en cours d'écriture, 
            # donc on la consomme pas et on la relira plus tard
            if not line.endswith(b"\n"):
                if line:
                    logger.info("ligne incomplète ignorée (va etre relue plus tard) : ", line)
                break
            # La ligne complète est consommée donc avance l'offset de son nombre d'octets
            offset += len(line)
            lignes += 1

            # Décode les octets en UTF-8. si l'octet est invalide il est remplacé.
            text = line.decode("utf-8", errors="replace").strip()
            # Ignore les lignes vides sans analyse.
            if not text:
                continue
            try:
                #convertit le texte JSON en dict.
                event = json.loads(text)
            except json.JSONDecodeError:
                #signale une ligne mal formée et continue la lecture des suivantes
                lignes_non += 1
                logger.warning("Ligne JSON invalide ignorée (fin à l'offset ", offset, " octets) : ", text)
                continue
            #lecteur acceptant uniquement les evenements json sous format dict
            if isinstance(event, dict):
                events.append(event)

    # Après lecture on mémorise la position atteinte pour le prochain démarrage
    save_offset(offset, offset_path)
    logger.info(
        "Lecture terminée : ", lignes, " ligne(s), ", len(events), " événement(s), ", lignes_non, " ligne(s) invalide(s), offset final ", offset,
    )
    return events #vide si rien de nouveau à lire

if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s - %(message)s",
    )
    #lit les nouveaux événements avec les chemins par défaut
    for evt in read_new_events():
        #affiche identifiant et timestamp de chaque événement
        print(evt.get("eventid"), evt.get("timestamp"))
