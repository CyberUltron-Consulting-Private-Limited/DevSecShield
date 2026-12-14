import json
from celery import Celery
from rich.console import Console
import time 
from dotenv import load_dotenv
import os
import sys
from helpers.agent.base_vuln import parse_vuln_list
from helpers.progress_writer import StateUpdateWriter
from helpers.agent.main import DASTAgent
from helpers.agent.context import StartDASTScanData
from helpers.checks.nuclei.run_nuclei import reap_orphan_browsers
from helpers.cancel_mark import skip_if_withdrawn, withdrawn
import urllib.parse


def _safe_url_for_log(url: str) -> str:
    try:
        p = urllib.parse.urlparse(str(url or ""))
        return p._replace(query="", fragment="", netloc=p.hostname or p.netloc).geturl()
    except Exception:
        return "<url>"

console = Console(markup=False)

#====================================== Setting credentials to connect to broker ================================================================
try:
    load_dotenv()
    is_docker_container = os.getenv("IS_DOCKER_CONTAINER", "False") == "True"
    
    RABBITMQ_HOST = os.getenv("RABBITMQ_HOST", "devsecshield-rabbitmq" if is_docker_container else "localhost")
    RABBITMQ_PORT = os.getenv("RABBITMQ_PORT", "5672" if is_docker_container else "4672")
    MONGO_HOST = os.getenv("MONGO_HOST", "devsecshield-mongodb" if is_docker_container else "localhost")
    MONGO_PORT = os.getenv("MONGO_PORT", "27017")

    env_label = "Docker" if is_docker_container else "Local"
    console.print(f"{env_label} environment detected", style="bold green")

    # broker url
    username = os.getenv("RABBIT_ADMIN_USERNAME")
    password = os.getenv("RABBIT_ADMIN_PASSWORD")
    if not username or not password:
        raise Exception("RABBIT_ADMIN_USERNAME or RABBIT_ADMIN_PASSWORD not set")
    broker_url = f"amqp://{username}:{password}@{RABBITMQ_HOST}:{RABBITMQ_PORT}"

    # mongo url — ignore a credential-less RABBIT_MONGO_CONNECTION_URL (common in local .env)
    # because docker Mongo is started with --auth.
    mongo_url = os.getenv("RABBIT_MONGO_CONNECTION_URL")
    rest = (mongo_url or "").split("://", 1)[-1]
    has_userinfo = "@" in rest and ":" in rest.split("@", 1)[0]
    if not has_userinfo:
        mongo_username = os.getenv("MONGO_INITDB_ROOT_USERNAME")
        mongo_password = os.getenv("MONGO_INITDB_ROOT_PASSWORD")
        if mongo_username and mongo_password:
            mongo_url = f"mongodb://{mongo_username}:{mongo_password}@{MONGO_HOST}:{MONGO_PORT}/?authSource=admin"
        else:
            mongo_url = mongo_url or f"mongodb://{MONGO_HOST}:{MONGO_PORT}/"

    console.print(f"Broker URL: {RABBITMQ_HOST}:{RABBITMQ_PORT}", style="bold green")
    console.print(f"Mongo URL: {MONGO_HOST}:{MONGO_PORT}", style="bold green")
    # SECURITY: Credentials masked - never log sensitive connection strings
    
except Exception as e :
    console.print(f"Error in getting credentials: {e}",style="dim red")
    sys.exit()

#============================================================== Registering tasks to worker ==================================================================== 

try:
    app = Celery('worker', broker=broker_url,backend=mongo_url)
    app.conf.update(
        RESULT_PERSISTENT=True,
        TASK_TRACK_STARTED=True,
        # SECURITY: Global task timeout defaults to prevent unbounded execution
        task_time_limit=43200,         # Hard kill after 12 hours (full authenticated DAST)
        task_soft_time_limit=41400,    # SoftTimeLimitExceeded after 11.5 hours
        task_acks_late=True,           # Re-queue if worker dies
        task_reject_on_worker_lost=True,
    )
    console.print(f"Celery App instantiated",style="bold green")


    
    # A run the backend withdrew while it was queued (a reinitialize replaced it) is never started: a revoke alone is
    # lost when no worker is up, on a restart and after 3 h (helpers/cancel_mark.py).
    @app.task(track_started=True , bind=True)
    @skip_if_withdrawn
    def dast(
        self,
        dast_dict_context: dict,
        ):
        try :

            # with open("mock_data.json", "r") as f:
            #     mock_data = json.load(f)
            #     return mock_data

            start_time = time.time()
            
            # STEP [ 1 ] : =========== Validate the context ======================
            dast_context = StartDASTScanData.model_validate_json(json.dumps(dast_dict_context))

            console.print(
                f"DAST context target={_safe_url_for_log(dast_context.target_url)} "
                f"max_urls={dast_context.max_urls} speed={dast_context.scan_speed} (auth redacted)",
                style="bold green",
            )
            
            progress_writer = StateUpdateWriter(self)

            dast_agent = DASTAgent(
                dast_context=dast_context,
                state_update_writer=progress_writer,
                task_id=getattr(getattr(self, "request", None), "id", None),
                is_cancelled=lambda: withdrawn(self),
            )

            parsed_vulnerabilities, metadata = dast_agent.run()
            end_time = time.time()
            duration_of_scan = end_time - start_time
            return {
                "results": parsed_vulnerabilities,
                "metadata": metadata,
                "duration_of_scan": duration_of_scan,
            }

        except Exception as e:
            console.print(f"Error in dast task: {type(e).__name__}", style="bold red")
            raise e
        finally:
            reap_orphan_browsers()
        

    console.print(f"Registered DAST scan task",style="bold green")





    @app.task(track_started=True , bind=True)
    def dast_estimation(
        self,
        dast_dict_context: dict,
        ):
        try :
            
            # STEP [ 1 ] : =========== Validate the context ======================
            dast_context = StartDASTScanData.model_validate_json(json.dumps(dast_dict_context))

            console.print(
                f"DAST estimate context target={_safe_url_for_log(dast_context.target_url)} "
                f"max_urls={dast_context.max_urls} (auth redacted)",
                style="bold green",
            )
            
            dast_agent = DASTAgent(
                dast_context=dast_context,
                task_id=getattr(getattr(self, "request", None), "id", None),
            )

            return dast_agent.estimate_credits()

        except Exception as e:
            console.print(f"Error in dast estimation task: {type(e).__name__}", style="bold red")
            raise e
        finally:
            reap_orphan_browsers()
        

    console.print(f"Registered DAST estimation task",style="bold green")


except Exception as e:
    console.print(f"Error in registering tasks: {e}",style="bold red")
    sys.exit()