from fastapi import FastAPI

from .classifier import classify_ticket
from .models import TicketRequest, TicketResponse

app = FastAPI(
    title="QueueStorm Warmup API",
    description="Rules-based CRM ticket classifier for the SUST CSE Carnival 2026 mock preliminary task.",
    version="1.0.0",
)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/sort-ticket", response_model=TicketResponse)
def sort_ticket(ticket: TicketRequest) -> TicketResponse:
    return classify_ticket(ticket)

@app.get("/")
def root():
    return {
        "message": "QueueStorm API is running",
        "health": "/health",
        "sort_ticket": "/sort-ticket",
        "docs": "/docs"
    }